#![cfg(test)]

use super::convert_to_qcow2;
use std::{fs, io};

/// Converts random disk images, then decodes the outcome and compares it with the original.
#[test]
fn conversion_fuzz() {
    let directory = tempfile::tempdir().unwrap();
    let raw_path = directory.path().join("image.img");
    let qcow2_path = directory.path().join("image.qcow2");

    for iteration in 0..64 {
        // The first iterations use sizes around the ones where a cluster, then an L2 table, is
        // full. The next few ones need multiple L2 tables.
        let raw_size = match iteration {
            0 => 0,
            1..4 => 65536 - 1 + iteration - 1,
            4..7 => 512 * 1024 * 1024 - 1 + iteration - 4,
            7..10 => rand::random_range(0..2 * 1024 * 1024 * 1024),
            _ => rand::random_range(0..4 * 1024 * 1024),
        };

        // Random pieces of data are written at random locations. The rest is zeroes.
        let mut raw_image = fs::File::create(&raw_path).unwrap();
        raw_image.set_len(raw_size).unwrap();
        if raw_size != 0 {
            for _ in 0..rand::random_range(0..16) {
                let start = rand::random_range(0..raw_size);
                let len = rand::random_range(1..=200_000).min(raw_size - start);
                let data = (0..len).map(|_| rand::random::<u8>()).collect::<Vec<_>>();
                io::Seek::seek(&mut raw_image, io::SeekFrom::Start(start)).unwrap();
                io::Write::write_all(&mut raw_image, &data).unwrap();
            }
        }
        drop(raw_image);

        convert_to_qcow2(
            &indicatif::MultiProgress::with_draw_target(indicatif::ProgressDrawTarget::hidden()),
            &raw_path,
            &qcow2_path,
        )
        .unwrap();

        let qcow2 = fs::read(&qcow2_path).unwrap();
        // Reads a big-endian integer at the given offset.
        macro_rules! read {
            ($ty:ty, $offset:expr) => {{
                let offset = usize::try_from($offset).unwrap();
                <$ty>::from_be_bytes(qcow2[offset..offset + size_of::<$ty>()].try_into().unwrap())
            }};
        }

        // Header.
        assert_eq!(&qcow2[..4], b"QFI\xfb");
        assert_eq!(read!(u32, 4), 3);
        assert_eq!(read!(u64, 8), 0);
        assert_eq!(read!(u32, 20), 16);
        let disk_size = read!(u64, 24);
        assert_eq!(disk_size, raw_size.next_multiple_of(512));
        assert_eq!(read!(u32, 32), 0);
        let l1_entries = u64::from(read!(u32, 36));
        assert_eq!(l1_entries, disk_size.div_ceil(512 * 1024 * 1024));
        let l1_offset = read!(u64, 40);
        let refcount_table_offset = read!(u64, 48);
        let refcount_table_clusters = u64::from(read!(u32, 56));
        assert_eq!(read!(u64, 72), 0);
        assert_eq!(read!(u32, 96), 4);
        assert_eq!(read!(u32, 100), 104);

        // Number of times that each cluster of the qcow2 image is used.
        assert_eq!(qcow2.len() % 65536, 0);
        let mut uses = vec![0u16; qcow2.len() / 65536];
        uses[0] += 1;
        for cluster in 0..(l1_entries * 8).div_ceil(65536) {
            uses[usize::try_from(l1_offset / 65536 + cluster).unwrap()] += 1;
        }
        for cluster in 0..refcount_table_clusters {
            uses[usize::try_from(refcount_table_offset / 65536 + cluster).unwrap()] += 1;
        }

        // Compare the content of the disk.
        let mut raw_image = fs::File::open(&raw_path).unwrap();
        let mut expected = vec![0; 65536];
        let zeroes = vec![0; 65536];
        for cluster in 0..disk_size.div_ceil(65536) {
            let len = (raw_size - cluster * 65536).min(65536);
            let (data, padding) = expected.split_at_mut(usize::try_from(len).unwrap());
            io::Read::read_exact(&mut raw_image, data).unwrap();
            padding.fill(0);

            let l1_entry = read!(u64, l1_offset + cluster / 8192 * 8);
            let mut l2_entry = 0;
            if l1_entry != 0 {
                assert_eq!(l1_entry >> 63, 1);
                let l2_offset = l1_entry & !(1 << 63);
                assert_eq!(l2_offset % 65536, 0);
                if cluster % 8192 == 0 {
                    uses[usize::try_from(l2_offset / 65536).unwrap()] += 1;
                }
                l2_entry = read!(u64, l2_offset + cluster % 8192 * 8);
            }
            if l2_entry == 0 {
                assert!(expected == zeroes);
            } else {
                assert_eq!(l2_entry >> 63, 1);
                let data_offset = l2_entry & !(1 << 63);
                assert_eq!(data_offset % 65536, 0);
                uses[usize::try_from(data_offset / 65536).unwrap()] += 1;
                let data_offset = usize::try_from(data_offset).unwrap();
                // Clusters full of zeroes must not be stored.
                assert!(expected != zeroes);
                assert!(qcow2[data_offset..data_offset + 65536] == expected);
            }
        }

        // Compare the reference counts. There must be no unused cluster.
        for block in 0..refcount_table_clusters * 8192 {
            let block_offset = read!(u64, refcount_table_offset + block * 8);
            if block_offset != 0 {
                uses[usize::try_from(block_offset / 65536).unwrap()] += 1;
            }
        }
        for (cluster, uses) in uses.iter().enumerate() {
            let cluster = u64::try_from(cluster).unwrap();
            assert_eq!(*uses, 1);
            let block_offset = read!(u64, refcount_table_offset + cluster / 32768 * 8);
            assert_ne!(block_offset, 0);
            assert_eq!(read!(u16, block_offset + cluster % 32768 * 2), *uses);
        }
    }
}
