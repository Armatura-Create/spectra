//! Authenticode (embedded and catalog) and PE version info (DESIGN §9.4).
//!
//! Revocation is not checked (`WTD_REVOKE_NONE`, cache-only URL retrieval): it
//! needs the network and can take seconds per file. Catalog checking matters:
//! many Windows binaries are signed only through system catalogs and would look
//! "unsigned" without it.

use std::os::windows::io::AsRawHandle;
use std::path::Path;

use spectra_protocol::report::{SignatureInfo, SignatureKind, SignatureStatus, VersionInfo};
use windows::Win32::Foundation::{
    CERT_E_EXPIRED, CERT_E_UNTRUSTEDROOT, HANDLE, HWND, TRUST_E_BAD_DIGEST, TRUST_E_NOSIGNATURE,
    TRUST_E_PROVIDER_UNKNOWN, TRUST_E_SUBJECT_FORM_UNKNOWN, TRUST_E_SUBJECT_NOT_TRUSTED,
};
use windows::Win32::Security::Cryptography::Catalog::{
    CATALOG_INFO, CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext,
};
use windows::Win32::Security::Cryptography::{
    BCRYPT_SHA1_ALGORITHM, BCRYPT_SHA256_ALGORITHM, CERT_CONTEXT, CERT_NAME_ISSUER_FLAG,
    CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW,
};
use windows::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_DATA_0,
    WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE,
    WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
};
use windows::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
};
use windows::core::{GUID, PCWSTR};

use super::{from_wide, wide};

const MAX_NAME_CHARS: usize = 256;

/// (signer, issuer) display names of the leaf certificate.
type SignerNames = (Option<String>, Option<String>);

pub fn verify(path: &Path) -> SignatureInfo {
    // "Unsigned" must mean *verified* unsigned: a file we cannot read is not checked.
    if std::fs::File::open(path).is_err() {
        return info(SignatureStatus::NotChecked, SignatureKind::None, None);
    }
    let path_w = wide(&path.to_string_lossy());
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: size_u32::<WINTRUST_FILE_INFO>(),
        pcwszFilePath: PCWSTR(path_w.as_ptr()),
        ..Default::default()
    };
    let mut data = trust_data(
        WTD_CHOICE_FILE,
        WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
    );
    let (status, names) = win_verify(&mut data);
    match classify(status) {
        Some(SignatureStatus::Unsigned) => catalog(path, &path_w)
            .unwrap_or_else(|| info(SignatureStatus::Unsigned, SignatureKind::None, None)),
        Some(status) => info(status, SignatureKind::Embedded, names),
        None => info(SignatureStatus::Error, SignatureKind::None, None),
    }
}

fn info(status: SignatureStatus, kind: SignatureKind, names: Option<SignerNames>) -> SignatureInfo {
    let (signer, issuer) = names.unwrap_or_default();
    SignatureInfo {
        status,
        kind,
        signer,
        issuer,
        signed_at: None,
    }
}

fn size_u32<T>() -> u32 {
    u32::try_from(std::mem::size_of::<T>()).unwrap_or(u32::MAX)
}

fn trust_data(
    choice: windows::Win32::Security::WinTrust::WINTRUST_DATA_UNION_CHOICE,
    union: WINTRUST_DATA_0,
) -> WINTRUST_DATA {
    WINTRUST_DATA {
        cbStruct: size_u32::<WINTRUST_DATA>(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: choice,
        Anonymous: union,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    }
}

/// Maps a WinVerifyTrust result; `Unsigned` means "try the catalogs".
fn classify(status: i32) -> Option<SignatureStatus> {
    let hr = windows::core::HRESULT(status);
    Some(match hr {
        h if h.is_ok() => SignatureStatus::Valid,
        h if h == TRUST_E_NOSIGNATURE
            || h == TRUST_E_SUBJECT_FORM_UNKNOWN
            || h == TRUST_E_PROVIDER_UNKNOWN =>
        {
            SignatureStatus::Unsigned
        }
        h if h == CERT_E_UNTRUSTEDROOT => SignatureStatus::UntrustedRoot,
        h if h == CERT_E_EXPIRED => SignatureStatus::Expired,
        h if h == TRUST_E_BAD_DIGEST || h == TRUST_E_SUBJECT_NOT_TRUSTED => {
            SignatureStatus::Invalid
        }
        _ => return None,
    })
}

/// Runs WinVerifyTrust (verify + close) and reads signer/issuer names in between.
fn win_verify(data: &mut WINTRUST_DATA) -> (i32, Option<SignerNames>) {
    let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    // SAFETY: `data` is fully initialised; the union member it selects points to a
    // structure that outlives this call (owned by the caller).
    let status = unsafe {
        WinVerifyTrust(
            HWND::default(),
            &mut action,
            (data as *mut WINTRUST_DATA).cast(),
        )
    };
    let names = signer_names(data.hWVTStateData);
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    // SAFETY: releases the state allocated by the verify call above.
    let _ = unsafe {
        WinVerifyTrust(
            HWND::default(),
            &mut action,
            (data as *mut WINTRUST_DATA).cast(),
        )
    };
    (status, names)
}

fn signer_names(state: HANDLE) -> Option<SignerNames> {
    if state.is_invalid() {
        return None;
    }
    // SAFETY: `state` is the live state handle from WinVerifyTrust (closed after us);
    // the returned pointers are owned by that state and checked for null.
    unsafe {
        let provider = WTHelperProvDataFromStateData(state);
        if provider.is_null() {
            return None;
        }
        let signer = WTHelperGetProvSignerFromChain(provider, 0, false, 0);
        if signer.is_null() || (*signer).csCertChain == 0 || (*signer).pasCertChain.is_null() {
            return None;
        }
        let leaf = (*(*signer).pasCertChain).pCert;
        if leaf.is_null() {
            return None;
        }
        Some((cert_name(leaf, 0), cert_name(leaf, CERT_NAME_ISSUER_FLAG)))
    }
}

/// # Safety
/// `cert` must point to a live CERT_CONTEXT.
unsafe fn cert_name(cert: *const CERT_CONTEXT, flags: u32) -> Option<String> {
    let mut buffer = [0u16; MAX_NAME_CHARS];
    // SAFETY: caller guarantees `cert`; `buffer` length is passed with the slice.
    let written = unsafe {
        CertGetNameStringW(
            cert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            flags,
            None,
            Some(&mut buffer),
        )
    };
    (written > 1)
        .then(|| from_wide(&buffer))
        .filter(|s| !s.is_empty())
}

/// Catalog signature (system files). `None` if no catalog contains the file.
fn catalog(path: &Path, path_w: &[u16]) -> Option<SignatureInfo> {
    let file = std::fs::File::open(path).ok()?;
    let file_handle = HANDLE(file.as_raw_handle());
    // SHA-256 catalogs first (modern Windows), then SHA-1 (older/third-party catalogs).
    [BCRYPT_SHA256_ALGORITHM, BCRYPT_SHA1_ALGORITHM]
        .into_iter()
        .find_map(|algorithm| {
            let mut admin = 0isize;
            // SAFETY: valid out pointer; algorithm names are static constants.
            unsafe { CryptCATAdminAcquireContext2(&mut admin, None, algorithm, None, None).ok()? };
            let result = catalog_with_admin(admin, file_handle, path_w);
            // SAFETY: releases the context acquired above exactly once.
            let _ = unsafe { CryptCATAdminReleaseContext(admin, 0) };
            result
        })
}

fn catalog_with_admin(admin: isize, file: HANDLE, path_w: &[u16]) -> Option<SignatureInfo> {
    let mut hash = [0u8; 64];
    let mut hash_len = hash.len() as u32;
    // SAFETY: `hash` is writable for `hash_len` bytes; `file` is an open file handle.
    unsafe {
        CryptCATAdminCalcHashFromFileHandle2(
            admin,
            file,
            &mut hash_len,
            Some(hash.as_mut_ptr()),
            None,
        )
        .ok()?
    };
    let hash = &mut hash[..hash_len as usize];
    // SAFETY: `hash` is the file hash computed above.
    let catalog = unsafe { CryptCATAdminEnumCatalogFromHash(admin, hash, None, None) };
    if catalog == 0 {
        return None;
    }
    let mut catalog_info = CATALOG_INFO {
        cbStruct: size_u32::<CATALOG_INFO>(),
        ..Default::default()
    };
    // SAFETY: `catalog` is a live catalog context; valid out pointer.
    let found = unsafe { CryptCATCatalogInfoFromContext(catalog, &mut catalog_info, 0) }.is_ok();
    let result = found.then(|| {
        let tag: String = hash.iter().map(|b| format!("{b:02X}")).collect();
        let tag_w = wide(&tag);
        let mut catalog_trust = WINTRUST_CATALOG_INFO {
            cbStruct: size_u32::<WINTRUST_CATALOG_INFO>(),
            pcwszCatalogFilePath: PCWSTR(catalog_info.wszCatalogFile.as_ptr()),
            pcwszMemberTag: PCWSTR(tag_w.as_ptr()),
            pcwszMemberFilePath: PCWSTR(path_w.as_ptr()),
            hMemberFile: file,
            pbCalculatedFileHash: hash.as_mut_ptr(),
            cbCalculatedFileHash: hash_len,
            hCatAdmin: admin,
            ..Default::default()
        };
        let mut data = trust_data(
            WTD_CHOICE_CATALOG,
            WINTRUST_DATA_0 {
                pCatalog: &mut catalog_trust,
            },
        );
        let (status, names) = win_verify(&mut data);
        match classify(status) {
            Some(SignatureStatus::Unsigned) | None => {
                info(SignatureStatus::Error, SignatureKind::Catalog, None)
            }
            Some(status) => info(status, SignatureKind::Catalog, names),
        }
    });
    // SAFETY: releases the catalog context exactly once.
    let _ = unsafe { CryptCATAdminReleaseCatalogContext(admin, catalog, 0) };
    result
}

/// CompanyName / ProductName / OriginalFilename / FileVersion of a PE file.
pub fn version_info(path: &Path) -> Option<VersionInfo> {
    let path_w = wide(&path.to_string_lossy());
    // SAFETY: NUL-terminated path.
    let size = unsafe { GetFileVersionInfoSizeW(PCWSTR(path_w.as_ptr()), None) };
    if size == 0 || size > 16 * 1024 * 1024 {
        return None;
    }
    let mut block = vec![0u8; size as usize];
    // SAFETY: `block` is writable for `size` bytes.
    unsafe {
        GetFileVersionInfoW(
            PCWSTR(path_w.as_ptr()),
            None,
            size,
            block.as_mut_ptr().cast(),
        )
        .ok()?
    };

    let query = |sub: &str| -> Option<(*const u8, u32)> {
        let sub_w = wide(sub);
        let mut pointer = std::ptr::null_mut();
        let mut len = 0u32;
        // SAFETY: `block` holds the version resource; the returned pointer points into it.
        let ok = unsafe {
            VerQueryValueW(
                block.as_ptr().cast(),
                PCWSTR(sub_w.as_ptr()),
                &mut pointer,
                &mut len,
            )
        };
        (ok.as_bool() && !pointer.is_null() && len > 0)
            .then_some((pointer.cast::<u8>().cast_const(), len))
    };
    let (translation, len) = query(r"\VarFileInfo\Translation")?;
    if len < 4 {
        return None;
    }
    // SAFETY: at least 4 bytes (language, code page) inside `block`; unaligned read.
    let (lang, codepage) = unsafe {
        (
            std::ptr::read_unaligned(translation.cast::<u16>()),
            std::ptr::read_unaligned(translation.add(2).cast::<u16>()),
        )
    };
    let field = |name: &str| -> Option<String> {
        let (pointer, chars) = query(&format!(r"\StringFileInfo\{lang:04x}{codepage:04x}\{name}"))?;
        let chars = (chars as usize).min(MAX_NAME_CHARS);
        // SAFETY: VerQueryValueW returns `chars` UTF-16 units inside `block`.
        let units = unsafe { std::slice::from_raw_parts(pointer.cast::<u16>(), chars) };
        Some(from_wide(units)).filter(|s| !s.is_empty())
    };
    Some(VersionInfo {
        company: field("CompanyName"),
        product: field("ProductName"),
        original_filename: field("OriginalFilename"),
        file_version: field("FileVersion"),
    })
}
