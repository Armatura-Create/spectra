//! MAM container of Windows 10+ Prefetch files: `MAM` + type byte + uncompressed
//! size, then Xpress Huffman data (decompressed by `RtlDecompressBufferEx` on
//! Windows, DESIGN §7.2). With the high bit of the type byte set, a CRC32 follows
//! the size; it is not checked (the parser that follows bounds every read).

/// Largest uncompressed Prefetch file accepted.
pub const MAX_UNCOMPRESSED: usize = 16 * 1024 * 1024;
/// `COMPRESSION_FORMAT_XPRESS_HUFF`.
pub const XPRESS_HUFFMAN: u8 = 4;

/// `(uncompressed size, compressed payload)`, or `None` if `data` is not a
/// MAM container of Xpress Huffman data within the size limit.
pub fn split(data: &[u8]) -> Option<(usize, &[u8])> {
    let kind = *data.get(3)?;
    if data.get(..3)? != b"MAM" || kind & 0x7F != XPRESS_HUFFMAN {
        return None;
    }
    let size = u32::from_le_bytes(data.get(4..8)?.try_into().ok()?) as usize;
    if size == 0 || size > MAX_UNCOMPRESSED {
        return None;
    }
    let start = if kind & 0x80 != 0 { 12 } else { 8 };
    Some((size, data.get(start..)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_with_and_without_crc() {
        let plain = [b"MAM\x04".as_slice(), &100u32.to_le_bytes(), b"xyz"].concat();
        assert_eq!(split(&plain), Some((100, b"xyz".as_slice())));
        let with_crc = [b"MAM\x84".as_slice(), &7u32.to_le_bytes(), b"CRC!", b"data"].concat();
        assert_eq!(split(&with_crc), Some((7, b"data".as_slice())));

        let lznt1 = [b"MAM\x02".as_slice(), &7u32.to_le_bytes()].concat();
        let huge = [b"MAM\x04".as_slice(), &u32::MAX.to_le_bytes()].concat();
        for bad in [b"SCCA".as_slice(), b"MA", &lznt1, &huge, b"MAM\x04\x01"] {
            assert_eq!(split(bad), None);
        }
    }
}
