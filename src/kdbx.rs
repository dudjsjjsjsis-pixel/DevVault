//! Format-level completeness checks. Cryptographic verification is performed by
//! the keepass crate. See https://keepass.info/help/kb/kdbx.html.

pub(crate) fn has_complete_frame(bytes: &[u8]) -> bool {
    complete_frame(bytes).is_some()
}

fn complete_frame(bytes: &[u8]) -> Option<()> {
    // Signatures and version have already been validated by keepass.
    let mut header = bytes.get(12..)?;
    loop {
        let (&id, field) = header.split_first()?;
        let (size, value) = length(field)?;
        let (value, rest) = value.split_at_checked(size)?;
        header = rest;
        if id == 0 {
            // KeePass uses CRLF CRLF; keepass-rs also writes an empty field.
            if !value.is_empty() && value != b"\r\n\r\n" {
                return None;
            }
            break;
        }
    }

    // Skip the header's SHA-256 and HMAC-SHA-256. Each encrypted block
    // contains a 32-byte HMAC followed by a 4-byte length and its data.
    let mut blocks = header.get(64..)?;
    loop {
        let (size, bytes) = length(blocks.get(32..)?)?;
        if size == 0 {
            return bytes.is_empty().then_some(());
        }
        blocks = bytes.get(size..)?;
    }
}

fn length(bytes: &[u8]) -> Option<(usize, &[u8])> {
    let (size, rest) = bytes.split_first_chunk::<4>()?;
    Some((u32::from_le_bytes(*size).try_into().ok()?, rest))
}
