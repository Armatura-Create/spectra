//! MSIX/AppX package files (D39). In a package the files carry no Authenticode
//! signature of their own; the package is signed instead:
//!
//! - `AppxSignature.p7x` = `PKCX` + PKCS#7 whose signed content holds an `APPX`
//!   structure of digests, among them `AXBM` = SHA-256 of `AppxBlockMap.xml`;
//! - `AppxBlockMap.xml` lists every file with its size and a SHA-256 per 64 KiB block.
//!
//! So a file is vouched for when the p7x signature is valid (checked with
//! WinVerifyTrust in `win::signature`), the block map matches `AXBM`, and the
//! file matches its block map entry. Everything here is platform-independent;
//! all inputs are untrusted files, so parsing is bounded and never panics.

use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use sha2::{Digest, Sha256};

pub const SIGNATURE_FILE: &str = "AppxSignature.p7x";
pub const BLOCK_MAP_FILE: &str = "AppxBlockMap.xml";
pub const MAX_SIGNATURE_BYTES: usize = 1024 * 1024;
pub const MAX_BLOCK_MAP_BYTES: usize = 16 * 1024 * 1024;
const BLOCK_SIZE: usize = 64 * 1024;
/// How far above a file its package root may be.
const MAX_PACKAGE_DEPTH: usize = 16;
const SHA256_METHOD: &str = "http://www.w3.org/2001/04/xmlenc#sha256";

/// The package root above `file` and the file's name inside the package as the
/// block map spells it (`Dir\app.exe`). `None` outside a package.
pub fn package_root(file: &Path) -> Option<(PathBuf, String)> {
    let root = file
        .ancestors()
        .skip(1)
        .take(MAX_PACKAGE_DEPTH)
        .find(|dir| dir.join(SIGNATURE_FILE).is_file() && dir.join(BLOCK_MAP_FILE).is_file())?;
    let name = file
        .strip_prefix(root)
        .ok()?
        .components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("\\");
    Some((root.to_path_buf(), name))
}

/// The digest stored under `tag` (`AXBM`, …) in the `APPX` structure inside the
/// signed content of a package signature.
pub fn appx_digest(signed_content: &[u8], tag: &[u8; 4]) -> Option<[u8; 32]> {
    let start = signed_content.windows(4).position(|w| w == b"APPX")? + 4;
    let mut rest = signed_content.get(start..)?;
    while rest.len() >= 36 && rest.starts_with(b"AX") {
        if &rest[..4] == tag {
            return rest[4..36].try_into().ok();
        }
        rest = &rest[36..];
    }
    None
}

/// How a file relates to its package.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageCheck {
    /// The block map is the signed one and the file matches its entry.
    Matches,
    /// The block map or the file differs from what was signed.
    Mismatch,
    /// The block map has no such file: it is not part of the package.
    NotInPackage,
    /// Unreadable files, a malformed block map or a hash other than SHA-256.
    Unverifiable,
}

/// Checks `file` (named `name` inside the package at `root`) against the block
/// map whose SHA-256 the package signature vouches for.
pub fn check_file(
    root: &Path,
    name: &str,
    file: &Path,
    signed_block_map: &[u8; 32],
) -> PackageCheck {
    let Some(block_map) = read_bounded(&root.join(BLOCK_MAP_FILE), MAX_BLOCK_MAP_BYTES) else {
        return PackageCheck::Unverifiable;
    };
    if Sha256::digest(&block_map).as_slice() != signed_block_map {
        return PackageCheck::Mismatch;
    }
    let Ok(text) = std::str::from_utf8(&block_map) else {
        return PackageCheck::Unverifiable;
    };
    match block_map_entry(text, name) {
        Err(_) => PackageCheck::Unverifiable,
        Ok(None) => PackageCheck::NotInPackage,
        Ok(Some(entry)) => match matches_entry(file, &entry) {
            Ok(true) => PackageCheck::Matches,
            Ok(false) => PackageCheck::Mismatch,
            Err(_) => PackageCheck::Unverifiable,
        },
    }
}

/// Reads a whole file if it is at most `max` bytes.
pub fn read_bounded(path: &Path, max: usize) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)
        .ok()?
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() <= max).then_some(bytes)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockMapEntry {
    pub size: u64,
    pub blocks: Vec<[u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockMapError {
    /// Not a block map, or a `File`/`Block` element we cannot read.
    Malformed,
    /// `HashMethod` other than SHA-256.
    UnsupportedHash,
}

/// The `File` element named `name` (case-insensitive), or `None`.
pub fn block_map_entry(xml: &str, name: &str) -> Result<Option<BlockMapEntry>, BlockMapError> {
    let mut tags = Tags { rest: xml };
    let root = tags
        .find(|t| t.name == "BlockMap")
        .ok_or(BlockMapError::Malformed)?;
    if root.attr("HashMethod").as_deref() != Some(SHA256_METHOD) {
        return Err(BlockMapError::UnsupportedHash);
    }
    while let Some(tag) = tags.next() {
        if tag.name != "File" {
            continue;
        }
        let file_name = tag.attr("Name").ok_or(BlockMapError::Malformed)?;
        if !file_name.eq_ignore_ascii_case(name) {
            continue;
        }
        let size = tag
            .attr("Size")
            .and_then(|s| s.parse().ok())
            .ok_or(BlockMapError::Malformed)?;
        let mut blocks = Vec::new();
        if !tag.self_closing {
            for block in tags.by_ref() {
                match block.name {
                    "/File" => break,
                    "Block" => blocks.push(block_hash(&block)?),
                    _ => {}
                }
            }
        }
        return Ok(Some(BlockMapEntry { size, blocks }));
    }
    Ok(None)
}

fn block_hash(tag: &Tag<'_>) -> Result<[u8; 32], BlockMapError> {
    let encoded = tag.attr("Hash").ok_or(BlockMapError::Malformed)?;
    base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(BlockMapError::Malformed)
}

/// Same size, and every 64 KiB block hashes to its entry.
fn matches_entry(path: &Path, entry: &BlockMapEntry) -> io::Result<bool> {
    let mut file = File::open(path)?;
    if file.metadata()?.len() != entry.size
        || entry.blocks.len() as u64 != entry.size.div_ceil(BLOCK_SIZE as u64)
    {
        return Ok(false);
    }
    let mut buffer = vec![0u8; BLOCK_SIZE];
    for expected in &entry.blocks {
        let mut filled = 0;
        while filled < BLOCK_SIZE {
            let n = file.read(&mut buffer[filled..])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        if Sha256::digest(&buffer[..filled]).as_slice() != expected {
            return Ok(false);
        }
    }
    Ok(true)
}

/// One start or end tag (`name` is `/File` for `</File>`).
struct Tag<'a> {
    name: &'a str,
    attrs: &'a str,
    self_closing: bool,
}

impl Tag<'_> {
    /// Attribute value with XML entities decoded.
    fn attr(&self, wanted: &str) -> Option<String> {
        let mut rest = self.attrs;
        loop {
            let eq = rest.find('=')?;
            let key = rest[..eq].trim();
            let after = rest[eq + 1..].trim_start();
            let quote = after.chars().next().filter(|c| *c == '"' || *c == '\'')?;
            let body = &after[1..];
            let end = body.find(quote)?;
            if key == wanted {
                return unescape(&body[..end]);
            }
            rest = &body[end + 1..];
        }
    }
}

/// Minimal tag scanner: enough for the block map (no DTDs, no CDATA needed).
struct Tags<'a> {
    rest: &'a str,
}

impl<'a> Iterator for Tags<'a> {
    type Item = Tag<'a>;

    fn next(&mut self) -> Option<Tag<'a>> {
        loop {
            let open = self.rest.find('<')?;
            let after = &self.rest[open + 1..];
            if let Some(comment) = after.strip_prefix("!--") {
                let end = comment.find("-->")?;
                self.rest = &comment[end + 3..];
                continue;
            }
            let close = after.find('>')?;
            let inner = &after[..close];
            self.rest = &after[close + 1..];
            if inner.starts_with('?') || inner.starts_with('!') {
                continue;
            }
            let self_closing = inner.ends_with('/');
            let inner = inner.trim_end_matches('/');
            let name_end = inner
                .find(|c: char| c.is_ascii_whitespace())
                .unwrap_or(inner.len());
            return Some(Tag {
                name: &inner[..name_end],
                attrs: &inner[name_end..],
                self_closing,
            });
        }
    }
}

fn unescape(text: &str) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let semi = after.find(';')?;
        let entity = &after[..semi];
        let c = match entity {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let code = match entity.strip_prefix("#x").or(entity.strip_prefix("#X")) {
                    Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                    None => entity.strip_prefix('#')?.parse().ok()?,
                };
                char::from_u32(code)?
            }
        };
        out.push(c);
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::tests::TempDir;

    fn b64(bytes: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    /// A package root with one file `Bin\app.exe` of `content`; returns the
    /// root and the digest the signature would carry for its block map.
    fn package(dir: &TempDir, content: &[u8]) -> (PathBuf, [u8; 32]) {
        let file = dir.write("Pkg/Bin/app.exe", content);
        let blocks: String = content
            .chunks(BLOCK_SIZE)
            .map(|block| {
                format!(
                    r#"<Block Hash="{}" Size="10"/>"#,
                    b64(&Sha256::digest(block))
                )
            })
            .collect();
        let xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!-- <File Name="Bin\app.exe" Size="1"/> in a comment is not an entry -->
<BlockMap xmlns="http://schemas.microsoft.com/appx/2010/blockmap" HashMethod="{SHA256_METHOD}">
<File Name="AppxManifest.xml" Size="0" LfhSize="48"/>
<File Name="Bin\app.exe" Size="{}" LfhSize="44">{blocks}</File>
<File Name="R&amp;D\notes.txt" Size="3" LfhSize="44"><Block Hash="{}"/></File>
</BlockMap>"#,
            content.len(),
            b64(&Sha256::digest(b"abc")),
        );
        let root = file.parent().unwrap().parent().unwrap().to_path_buf();
        dir.write("Pkg/AppxBlockMap.xml", xml.as_bytes());
        dir.write("Pkg/AppxSignature.p7x", b"PKCX");
        (root, Sha256::digest(xml.as_bytes()).into())
    }

    #[test]
    fn files_are_checked_against_the_signed_block_map() {
        let dir = TempDir::new("appx");
        let content: Vec<u8> = (0..BLOCK_SIZE * 2 + 5).map(|i| (i % 251) as u8).collect();
        let (root, signed) = package(&dir, &content);
        let file = root.join("Bin").join("app.exe");

        let (found, name) = package_root(&file).unwrap();
        assert_eq!(
            (found.as_path(), name.as_str()),
            (root.as_path(), "Bin\\app.exe")
        );
        assert_eq!(
            check_file(&root, &name, &file, &signed),
            PackageCheck::Matches
        );
        assert_eq!(
            check_file(&root, "bin\\APP.EXE", &file, &signed),
            PackageCheck::Matches,
            "names are case-insensitive"
        );
        assert_eq!(
            check_file(&root, "Bin\\dropped.dll", &file, &signed),
            PackageCheck::NotInPackage
        );

        // A block map that is not the signed one.
        assert_eq!(
            check_file(&root, &name, &file, &[0; 32]),
            PackageCheck::Mismatch
        );

        // One byte changed in the last block, then a size change.
        let mut patched = content.clone();
        *patched.last_mut().unwrap() ^= 1;
        std::fs::write(&file, &patched).unwrap();
        assert_eq!(
            check_file(&root, &name, &file, &signed),
            PackageCheck::Mismatch
        );
        std::fs::write(&file, &content[..content.len() - 1]).unwrap();
        assert_eq!(
            check_file(&root, &name, &file, &signed),
            PackageCheck::Mismatch
        );
    }

    #[test]
    fn files_outside_a_package_have_no_root() {
        let dir = TempDir::new("noappx");
        let file = dir.write("Loose/app.exe", b"MZ");
        dir.write("Loose/AppxBlockMap.xml", b"<BlockMap/>"); // no signature next to it
        assert_eq!(package_root(&file), None);
    }

    #[test]
    fn block_map_parsing_is_strict_and_bounded() {
        let hash = b64(&[7; 32]);
        let xml = format!(
            r#"<BlockMap HashMethod="{SHA256_METHOD}"><File Name="R&amp;D\x&#x41;.dll" Size="1"><Block Hash="{hash}"/></File><File Name="e.dat" Size="0"/></BlockMap>"#
        );
        assert_eq!(
            block_map_entry(&xml, "R&D\\xA.dll"),
            Ok(Some(BlockMapEntry {
                size: 1,
                blocks: vec![[7; 32]]
            }))
        );
        assert_eq!(
            block_map_entry(&xml, "e.dat"),
            Ok(Some(BlockMapEntry {
                size: 0,
                blocks: vec![]
            }))
        );
        assert_eq!(block_map_entry(&xml, "missing"), Ok(None));

        let sha512 = xml.replace("xmlenc#sha256", "xmlenc#sha512");
        assert_eq!(
            block_map_entry(&sha512, "e.dat"),
            Err(BlockMapError::UnsupportedHash)
        );
        let short_hash = xml.replace(&hash, &b64(&[7; 31]));
        assert_eq!(
            block_map_entry(&short_hash, "R&D\\xA.dll"),
            Err(BlockMapError::Malformed)
        );
        for broken in [
            "",
            "<File Name=\"a\"",
            "<BlockMap HashMethod=\"x",
            "garbage",
        ] {
            assert!(block_map_entry(broken, "a").is_err(), "{broken}");
        }
    }

    #[test]
    fn appx_digests_are_found_by_tag() {
        let mut content = b"\x30\x82\x01\x00 DER prefix APPX".to_vec();
        for (tag, byte) in [
            (b"AXPC", 1u8),
            (b"AXCD", 2),
            (b"AXCT", 3),
            (b"AXBM", 4),
            (b"AXCI", 5),
        ] {
            content.extend_from_slice(tag);
            content.extend_from_slice(&[byte; 32]);
        }
        assert_eq!(appx_digest(&content, b"AXBM"), Some([4; 32]));
        assert_eq!(appx_digest(&content, b"AXCI"), Some([5; 32]));
        assert_eq!(appx_digest(&content, b"AXZZ"), None);
        assert_eq!(
            appx_digest(&content[..content.len() - 40], b"AXCI"),
            None,
            "truncated"
        );
        assert_eq!(appx_digest(b"no structure", b"AXBM"), None);
    }
}
