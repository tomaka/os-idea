//! Detection of the filesystems found on disks.
//!
//! Contrary to the kernel, which only knows how to use a filesystem whose format is known in advance,
//! this module finds out what a disk or a partition contains.

use alloc::{string::String, vec::Vec};

/// Filesystem found by [`detect_by_preference`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filesystem {
    /// Format, as defined by the `files-disks` interface.
    pub format: &'static str,
    /// Name of the format according to the kernel.
    pub linux_name: &'static str,
    /// Label chosen by the user. Empty if there is none.
    pub label: String,
    /// Identifier of the filesystem. Empty if there is none.
    pub uuid: Vec<u8>,
}

/// Returns the filesystems found at the start of a disk or partition.
///
/// There can be more than one, as DVDs typically contain the same files in two different formats. The
/// best one comes first.
///
/// `read_exact_at` must fill the buffer with the content of the disk or partition at the given offset
/// in bytes, or return `false` if that isn't possible.
// TODO: find the label of the NTFS and UDF filesystems
pub fn detect_by_preference(
    mut read_exact_at: impl FnMut(u64, &mut [u8]) -> bool,
) -> Vec<Filesystem> {
    let mut found = Vec::new();

    let mut boot_sector = [0; 512];
    if !read_exact_at(0, &mut boot_sector) {
        return found;
    }

    if boot_sector.starts_with(b"XFSB") {
        found.push(Filesystem {
            format: "xfs",
            linux_name: "xfs",
            label: label(&boot_sector[108..120]),
            uuid: boot_sector[32..48].to_vec(),
        });
    }

    let mut ext = [0; 1024];
    if read_exact_at(1024, &mut ext)
        && ext[56..58] == [0x53, 0xef]
        // A disk can contain only the journal of a filesystem that is found on a different disk.
        && ext[96] & 0x8 == 0
    {
        found.push(Filesystem {
            format: "ext",
            linux_name: "ext4",
            label: label(&ext[120..136]),
            uuid: ext[104..120].to_vec(),
        });
    }

    let mut btrfs = [0; 1024];
    if read_exact_at(65536, &mut btrfs) && btrfs[64..72] == *b"_BHRfS_M" {
        found.push(Filesystem {
            format: "btrfs",
            linux_name: "btrfs",
            label: label(&btrfs[299..555]),
            uuid: btrfs[32..48].to_vec(),
        });
    }

    if boot_sector[3..11] == *b"EXFAT   " {
        // The label is one of the first entries of the root directory.
        let mut exfat_label = String::new();
        let cluster_heap_offset = u32_at(&boot_sector, 88);
        let root_directory_cluster = u32_at(&boot_sector, 96);
        let mut root_directory = [0; 512];
        if let Some(cluster) = root_directory_cluster.checked_sub(2)
            && let (sector_shift @ 9..=12, cluster_shift @ 0..=25) =
                (boot_sector[108], boot_sector[109])
            && read_exact_at(
                (u64::from(cluster_heap_offset) + (u64::from(cluster) << cluster_shift))
                    << sector_shift,
                &mut root_directory,
            )
            && let Some(entry) = root_directory
                .as_chunks::<32>()
                .0
                .iter()
                .find(|entry| entry[0] == 0x83)
        {
            let units = entry[2..24]
                .as_chunks::<2>()
                .0
                .iter()
                .take(usize::from(entry[1]))
                .map(|unit| u16::from_le_bytes(*unit))
                .collect::<Vec<_>>();
            exfat_label = String::from_utf16_lossy(&units);
        }
        found.push(Filesystem {
            format: "exfat",
            linux_name: "exfat",
            label: exfat_label,
            uuid: boot_sector[100..104].to_vec(),
        });
    }

    if boot_sector[3..11] == *b"NTFS    " {
        found.push(Filesystem {
            format: "ntfs",
            linux_name: "ntfs3",
            label: String::new(),
            uuid: boot_sector[72..80].to_vec(),
        });
    }

    // There is no reliable way to recognize FAT. The start of a partition table, for example, looks
    // similar. These are the same verifications as the ones of the kernel.
    let fat_sector_size = u16::from_le_bytes([boot_sector[11], boot_sector[12]]);
    if boot_sector[510..512] == [0x55, 0xaa]
        && matches!(fat_sector_size, 512 | 1024 | 2048 | 4096)
        // Number of sectors per cluster.
        && boot_sector[13].is_power_of_two()
        // Number of reserved sectors.
        && boot_sector[14..16] != [0, 0]
        // Number of copies of the allocation table.
        && boot_sector[16] != 0
        // Type of medium.
        && matches!(boot_sector[21], 0xf0 | 0xf8..)
    {
        // In FAT32, the size of the allocation table is stored elsewhere.
        let extension = if boot_sector[22..24] == [0, 0] {
            &boot_sector[66..90]
        } else {
            &boot_sector[38..62]
        };
        // The extension is optional, and starts with a signature.
        let (label, uuid) = if matches!(extension[0], 0x28 | 0x29) {
            (label(&extension[5..16]), extension[1..5].to_vec())
        } else {
            (String::new(), Vec::new())
        };
        found.push(Filesystem {
            format: "fat",
            linux_name: "vfat",
            label: if label == "NO NAME" {
                String::new()
            } else {
                label
            },
            uuid,
        });
    }

    // The formats of optical discs start with a list of descriptors of 2048 bytes. The ones of
    // ISO 9660 come first, followed with the ones of UDF.
    let mut iso9660 = None;
    let mut has_udf = false;
    // The number is arbitrary. There are normally fewer than ten descriptors.
    for index in 0..64 {
        let mut descriptor = [0; 1024];
        if !read_exact_at(32768 + index * 2048, &mut descriptor) {
            break;
        }
        match &descriptor[1..6] {
            b"CD001" => {
                // Primary volume descriptor.
                if descriptor[0] == 1 && iso9660.is_none() {
                    // Date and time of creation, as text. Filled with the digit 0 if unknown.
                    let date = &descriptor[813..830];
                    iso9660 = Some(Filesystem {
                        format: "iso9660",
                        linux_name: "iso9660",
                        label: label(&descriptor[40..72]),
                        uuid: if date[..16].iter().all(|byte| matches!(byte, b'0' | 0)) {
                            Vec::new()
                        } else {
                            date.to_vec()
                        },
                    });
                }
            }
            b"NSR02" | b"NSR03" => has_udf = true,
            b"BEA01" | b"BOOT2" | b"TEA01" => {}
            _ => break,
        }
    }
    if has_udf {
        found.push(Filesystem {
            format: "udf",
            linux_name: "udf",
            label: String::new(),
            uuid: Vec::new(),
        });
    }
    found.extend(iso9660);

    found
}

/// Returns the name that a GUID partition table gives to a partition. Returns an empty string if the
/// disk uses a different type of partition table, or if there is no such partition.
///
/// The kernel also provides this name, but replaces the characters that aren't ASCII with other ones.
///
/// `sector_size` is the size in bytes of the logical sectors of the disk. See [`detect_by_preference`]
/// for `read_exact_at`.
pub fn gpt_partition_name(
    number: u32,
    sector_size: u64,
    mut read_exact_at: impl FnMut(u64, &mut [u8]) -> bool,
) -> String {
    let mut header = [0; 512];
    if !read_exact_at(sector_size, &mut header) || !header.starts_with(b"EFI PART") {
        return String::new();
    }
    let first_sector = u64::from(u32_at(&header, 72)) | (u64::from(u32_at(&header, 76)) << 32);
    let num_entries = u32_at(&header, 80);
    let entry_size = u32_at(&header, 84);
    let Some(index) = number.checked_sub(1).filter(|index| *index < num_entries) else {
        return String::new();
    };
    let mut entry = [0; 128];
    let is_read = first_sector
        .checked_mul(sector_size)
        .and_then(|offset| offset.checked_add(u64::from(index) * u64::from(entry_size)))
        .is_some_and(|offset| read_exact_at(offset, &mut entry));
    if !is_read {
        return String::new();
    }
    let units = entry[56..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|unit| u16::from_le_bytes(*unit))
        .take_while(|unit| *unit != 0)
        .collect::<Vec<_>>();
    String::from_utf16_lossy(&units)
}

/// Reads a little endian number.
///
/// # Panic
///
/// Panics if `offset` is out of range.
fn u32_at(bytes: &[u8; 512], offset: usize) -> u32 {
    let Some(bytes) = bytes[offset..].first_chunk::<4>() else {
        panic!()
    };
    u32::from_le_bytes(*bytes)
}

/// Decodes a label that is followed with null characters or spaces.
fn label(bytes: &[u8]) -> String {
    let bytes = bytes.split(|byte| *byte == 0).next().unwrap_or(&[]);
    String::from(String::from_utf8_lossy(bytes).trim_end())
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    /// Generates disks that contain random filesystems and random data, and verifies that exactly
    /// these filesystems are detected.
    #[test]
    fn fuzz() {
        // State of the xorshift random number generator.
        let mut rng = 0x2545_f491_4f6c_dd1du64;
        let mut num_detected = 0;

        for _ in 0..3_000 {
            let mut disk = vec![0u8; 70_000];
            for byte in &mut disk[..4096] {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                *byte = rng.to_le_bytes()[0];
            }
            let random = rng.rotate_left(20);

            // Make sure that the random data isn't accidentally a filesystem.
            disk[510] = 0;
            disk[1024 + 56] = 0;

            let mut expected = Vec::new();
            let label = [&b"foo"[..], b"", b"Hello wor"][usize::try_from(random % 3).unwrap()];
            let mut put = Vec::<(usize, &[u8])>::new();
            match (random >> 8) % 10 {
                0 => {
                    put.extend([(0, &b"XFSB"[..]), (108, &[0; 12]), (108, label)]);
                    expected.push(("xfs", 32..48, true));
                }
                1 => {
                    put.extend([(1024 + 56, &[0x53, 0xef][..]), (1024 + 96, &[0x2])]);
                    put.extend([(1024 + 120, &[0; 16][..]), (1024 + 120, label)]);
                    expected.push(("ext", 1024 + 104..1024 + 120, true));
                }
                2 => put.extend([(1024 + 56, &[0x53, 0xef][..]), (1024 + 96, &[0x8])]),
                3 => {
                    put.extend([(65536 + 64, &b"_BHRfS_M"[..]), (65536 + 299, label)]);
                    expected.push(("btrfs", 65536 + 32..65536 + 48, true));
                }
                4 => {
                    put.push((3, b"NTFS    "));
                    expected.push(("ntfs", 72..80, false));
                }
                5 => {
                    put.extend([(510, &[0x55, 0xaa][..]), (11, &[0, 2, 8, 32, 0, 2])]);
                    put.extend([(21, &[0xf8, 0, 0][..]), (66, &[0x29])]);
                    put.extend([(71, &b"           "[..]), (71, label)]);
                    expected.push(("fat", 67..71, true));
                }
                6 => {
                    put.extend([(510, &[0x55, 0xaa][..]), (11, &[0, 2, 8, 1, 0, 2])]);
                    put.extend([(21, &[0xf0, 1, 0][..]), (38, &[0x29])]);
                    put.extend([(43, &b"NO NAME    "[..])]);
                    expected.push(("fat", 39..43, false));
                }
                7 => {
                    put.extend([(32768, &b"\x01CD001"[..]), (32768 + 40, &[b' '; 32])]);
                    put.extend([(32768 + 40, label), (32768 + 813, b"2026122912000000\0")]);
                    put.extend([(34816, &b"\xffCD001"[..])]);
                    if random >> 63 == 0 {
                        put.extend([(36864, &b"\0BEA01"[..]), (38912, b"\0NSR02")]);
                        expected.push(("udf", 0..0, false));
                    }
                    expected.push(("iso9660", 32768 + 813..32768 + 830, true));
                }
                8 => {
                    // The root directory is at `(4 + ((3 - 2) << 1)) << 9`.
                    put.extend([(3, &b"EXFAT   "[..]), (88, &[4, 0, 0, 0]), (108, &[9, 1])]);
                    put.extend([(96, &[3, 0, 0, 0][..]), (3072, &[0; 512])]);
                    put.extend([(3072 + 32, &[0x83, 3, b'f', 0, b'o', 0, b'o', 0][..])]);
                    expected.push(("exfat", 100..104, true));
                }
                _ => {}
            }
            for (offset, bytes) in put {
                disk[offset..][..bytes.len()].copy_from_slice(bytes);
            }

            let detected = super::detect_by_preference(|offset, out| {
                let offset = usize::try_from(offset).unwrap();
                let Some(content) = disk.get(offset..offset.saturating_add(out.len())) else {
                    return false;
                };
                out.copy_from_slice(content);
                true
            });
            assert_eq!(detected.len(), expected.len());
            for (detected, (format, uuid, has_label)) in detected.iter().zip(expected) {
                num_detected += 1;
                assert_eq!(detected.format, format);
                assert_eq!(detected.uuid, disk[uuid]);
                let label = match (has_label, format) {
                    (true, "exfat") => "foo",
                    (true, _) => core::str::from_utf8(label).unwrap(),
                    (false, _) => "",
                };
                assert_eq!(detected.label, label);
            }

            // Add a partition table with 4 entries of 256 bytes at the sector 3.
            let number = u32::try_from((random >> 16) % 6).unwrap();
            disk[512..1024].fill(0);
            disk[512..520].copy_from_slice(b"EFI PART");
            disk[512 + 72] = 3;
            disk[512 + 80] = 4;
            disk[512 + 85] = 1;
            disk[1536..2560].fill(0);
            for (index, unit) in "Données".encode_utf16().enumerate() {
                disk[1536 + 2 * 256 + 56 + index * 2..][..2].copy_from_slice(&unit.to_le_bytes());
            }
            assert_eq!(
                super::gpt_partition_name(number, 512, |offset, out| {
                    let offset = usize::try_from(offset).unwrap();
                    out.copy_from_slice(&disk[offset..][..out.len()]);
                    true
                }),
                if number == 3 { "Données" } else { "" }
            );

            // Completely invalid values and disks that are too small must not cause any panic.
            for byte in &mut disk[512 + 72..512 + 88] {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                *byte = rng.to_le_bytes()[0];
            }
            super::gpt_partition_name(number, 512, |offset, out| {
                offset < 4096 && {
                    out.fill(0xff);
                    out.copy_from_slice(&disk[usize::try_from(offset).unwrap()..][..out.len()]);
                    true
                }
            });
            let len = usize::try_from(random % 70_000).unwrap();
            for (index, byte) in disk[..512].iter_mut().enumerate() {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                if rng.is_multiple_of(4) && !(3..11).contains(&index) {
                    *byte = rng.to_le_bytes()[1];
                }
            }
            super::detect_by_preference(|offset, out| {
                let Some(content) = usize::try_from(offset)
                    .ok()
                    .and_then(|offset| disk[..len].get(offset..offset.checked_add(out.len())?))
                else {
                    return false;
                };
                out.copy_from_slice(content);
                true
            });
        }

        // Make sure that the test actually tests something.
        assert!(num_detected > 1000);
    }
}
