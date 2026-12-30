//! Authenticode (embedded and catalog), MSIX/AppX package signatures, and PE
//! version info (DESIGN §9.4, D39).
//!
//! Revocation is not checked (`WTD_REVOKE_NONE`, cache-only URL retrieval): it
//! needs the network and can take seconds per file. Catalog checking matters:
//! many Windows binaries are signed only through system catalogs and would look
//! "unsigned" without it. The same holds for Store/MSIX apps (Windows 11 widgets),
//! whose files are covered by the package signature only.

use std::os::windows::io::AsRawHandle;
use std::path::Path;

use spectra_protocol::report::{SignatureInfo, SignatureKind, SignatureStatus, VersionInfo};
use windows::Win32::Foundation::{
    CERT_E_CHAINING, CERT_E_EXPIRED, CERT_E_UNTRUSTEDROOT, HANDLE, HWND, TRUST_E_BAD_DIGEST,
    TRUST_E_NOSIGNATURE, TRUST_E_PROVIDER_UNKNOWN, TRUST_E_SUBJECT_FORM_UNKNOWN,
    TRUST_E_SUBJECT_NOT_TRUSTED,
};
use windows::Win32::Security::Cryptography::Catalog::{
    CATALOG_INFO, CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext,
};
use windows::Win32::Security::Cryptography::{
    BCRYPT_SHA1_ALGORITHM, BCRYPT_SHA256_ALGORITHM, CERT_CONTEXT, CERT_NAME_ISSUER_FLAG,
    CERT_NAME_SIMPLE_DISPLAY_TYPE, CMSG_CONTENT_PARAM, CertGetNameStringW, CryptMsgClose,
    CryptMsgGetParam, CryptMsgOpenToDecode, CryptMsgUpdate, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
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
use crate::appx::{self, PackageCheck};
use crate::files;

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
    let embedded = match classify(status) {
        Some(SignatureStatus::Valid) => {
            return info(SignatureStatus::Valid, SignatureKind::Embedded, names);
        }
        Some(SignatureStatus::Unsigned) => {
            return catalog(path, &path_w)
                .or_else(|| package(path))
                .unwrap_or_else(|| info(SignatureStatus::Unsigned, SignatureKind::None, None));
        }
        Some(status) => info(status, SignatureKind::Embedded, names),
        None => info(SignatureStatus::Error, SignatureKind::None, None),
    };
    // An embedded signature that does not verify does not hide a valid catalog
    // signature, as for Windows itself. Seen on Windows 11: OS DLLs whose embedded
    // chain cannot be built offline (CERT_E_CHAINING) but which a catalog covers.
    match catalog(path, &path_w) {
        Some(catalog) if catalog.status == SignatureStatus::Valid => catalog,
        _ => embedded,
    }
}

/// A file of an installed MSIX/AppX package (D39, see `crate::appx`). `None` if
/// the file is not part of a package, so it stays verified-unsigned.
fn package(path: &Path) -> Option<SignatureInfo> {
    let (root, name) = appx::package_root(path)?;
    let signature_path = root.join(appx::SIGNATURE_FILE);
    let signature_w = wide(&signature_path.to_string_lossy());
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: size_u32::<WINTRUST_FILE_INFO>(),
        pcwszFilePath: PCWSTR(signature_w.as_ptr()),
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
        Some(SignatureStatus::Valid) => {}
        Some(SignatureStatus::Unsigned) | None => {
            return Some(info(SignatureStatus::Error, SignatureKind::Package, None));
        }
        Some(status) => return Some(info(status, SignatureKind::Package, names)),
    }
    // The signature is valid: does it vouch for this block map, and the map for this file?
    let signed_block_map = appx::read_bounded(&signature_path, appx::MAX_SIGNATURE_BYTES)
        .and_then(|bytes| signed_content(bytes.strip_prefix(b"PKCX")?))
        .and_then(|content| appx::appx_digest(&content, b"AXBM"));
    let Some(signed_block_map) = signed_block_map else {
        return Some(info(SignatureStatus::Error, SignatureKind::Package, None));
    };
    match appx::check_file(&root, &name, path, &signed_block_map) {
        PackageCheck::Matches => Some(info(SignatureStatus::Valid, SignatureKind::Package, names)),
        PackageCheck::Mismatch => Some(info(
            SignatureStatus::Invalid,
            SignatureKind::Package,
            names,
        )),
        PackageCheck::NotInPackage => None,
        PackageCheck::Unverifiable => {
            Some(info(SignatureStatus::Error, SignatureKind::Package, None))
        }
    }
}

/// The signed content (inner `ContentInfo` bytes) of a DER PKCS#7 message.
fn signed_content(pkcs7: &[u8]) -> Option<Vec<u8>> {
    let encoding = X509_ASN_ENCODING.0 | PKCS_7_ASN_ENCODING.0;
    // SAFETY: no pointers are passed; the returned message handle is closed below.
    let message = unsafe { CryptMsgOpenToDecode(encoding, 0, 0, None, None, None) };
    if message.is_null() {
        return None;
    }
    let content = (|| {
        // SAFETY: `message` is a live decode handle; `pkcs7` is a readable slice
        // (bounded by MAX_SIGNATURE_BYTES, so its length fits in u32).
        unsafe { CryptMsgUpdate(message, Some(pkcs7), true).ok()? };
        let mut size = 0u32;
        // SAFETY: size query with no buffer; `size` is a valid out pointer.
        unsafe { CryptMsgGetParam(message, CMSG_CONTENT_PARAM, 0, None, &mut size).ok()? };
        let mut buffer = vec![0u8; size as usize];
        // SAFETY: `buffer` is writable for `size` bytes, which the call updates.
        unsafe {
            CryptMsgGetParam(
                message,
                CMSG_CONTENT_PARAM,
                0,
                Some(buffer.as_mut_ptr().cast()),
                &mut size,
            )
            .ok()?
        };
        buffer.truncate(size as usize);
        Some(buffer)
    })();
    // SAFETY: closes the handle opened above exactly once.
    let _ = unsafe { CryptMsgClose(Some(message)) };
    content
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
        // Signed, but the chain needs certificates we may not download (no network
        // besides the backend, AGENTS.md §4.11): not verified either way.
        h if h == CERT_E_CHAINING => SignatureStatus::Error,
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

    // Where a value starts inside `block`, and its length as the resource states it.
    // The length comes from the file, so it is a claim: it is checked before reading.
    let query = |sub: &str| -> Option<(usize, usize)> {
        let sub_w = wide(sub);
        let mut pointer = std::ptr::null_mut();
        let mut len = 0u32;
        // SAFETY: `block` holds the version resource; valid out pointers. The returned
        // pointer is only compared with `block`, never read through.
        let ok = unsafe {
            VerQueryValueW(
                block.as_ptr().cast(),
                PCWSTR(sub_w.as_ptr()),
                &mut pointer,
                &mut len,
            )
        };
        if !ok.as_bool() || pointer.is_null() || len == 0 {
            return None;
        }
        let offset = pointer.addr().checked_sub(block.as_ptr().addr())?;
        Some((offset, len as usize))
    };
    let (offset, len) = query(r"\VarFileInfo\Translation")?;
    if len < 4 {
        return None;
    }
    let translation = files::wide_units(&block, offset, 2);
    let &[lang, codepage] = translation.as_slice() else {
        return None;
    };
    let field = |name: &str| -> Option<String> {
        let (offset, chars) = query(&format!(r"\StringFileInfo\{lang:04x}{codepage:04x}\{name}"))?;
        let units = files::wide_units(&block, offset, chars.min(MAX_NAME_CHARS));
        Some(from_wide(&units)).filter(|s| !s.is_empty())
    };
    Some(VersionInfo {
        company: field("CompanyName"),
        product: field("ProductName"),
        original_filename: field("OriginalFilename"),
        file_version: field("FileVersion"),
    })
}
