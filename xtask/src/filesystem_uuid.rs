//! Conversion of the identifiers of filesystems.

use alloc::{format, string::String, vec::Vec};

mod tests;

/// Parses the UUID of a filesystem, in the format shown by the `blkid` command of Linux. Returns the
/// bytes of the `uuid` field of the `files-disks` interface, in lowercase hexadecimal.
///
/// The format of the filesystem is determined from the one of the UUID.
pub fn parse(uuid: &str) -> Result<String, String> {
    let is_little_endian = match uuid.split('-').map(str::len).collect::<Vec<_>>()[..] {
        // Btrfs, ext, and XFS.
        [8, 4, 4, 4, 12] => false,
        // FAT and exFAT, whose identifier is a number stored in little endian.
        [4, 4] => true,
        // Same for NTFS.
        [16] => true,
        _ => {
            return Err(String::from(
                "must have the format `01234567-89ab-cdef-0123-456789abcdef`, `0123-4567`, or \
                 `0123456789abcdef`",
            ));
        }
    };
    let mut bytes = uuid
        .replace('-', "")
        .as_bytes()
        .chunks(2)
        .map(|digits| {
            digits
                .iter()
                .try_fold(0, |byte, digit| {
                    Some(byte * 16 + char::from(*digit).to_digit(16)?)
                })
                .ok_or_else(|| String::from("must only contain hexadecimal digits"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if is_little_endian {
        bytes.reverse();
    }
    Ok(bytes
        .into_iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>())
}
