use std::{fs, io, path::Path};

mod tests;

/// Converts the raw disk image at `raw_image_path` into a qcow2 image at `qcow2_image_path`. If
/// the destination already exists, it is overwritten.
///
/// The parts of the disk that only contain zeroes aren't stored in the qcow2 image. The image is
/// neither compressed nor encrypted, and has no backing file.
///
/// As the size of a disk is always a whole number of sectors, the size of the raw image is rounded
/// up to a multiple of 512 bytes.
///
/// See <https://www.qemu.org/docs/master/interop/qcow2.html> for the specification of the format.
pub fn convert_to_qcow2(
    multi: &indicatif::MultiProgress,
    raw_image_path: impl AsRef<Path>,
    qcow2_image_path: impl AsRef<Path>,
) -> Result<(), io::Error> {
    // A qcow2 image is made of clusters. This is the default size of a cluster in QEMU.
    let cluster_bits = 16u32;
    let cluster_size = 1u64 << cluster_bits;
    // Number of 64-bit entries in a cluster of the L1, L2, and reference count tables.
    let entries_per_table = cluster_size / 8;
    // Number of 16-bit entries in a reference count block.
    let entries_per_refcount_block = cluster_size / 2;
    // Flag in the entries of the L1 and L2 tables indicating that the reference count of the
    // cluster being pointed to is exactly one.
    let copied_flag = 1u64 << 63;

    let mut raw_image = fs::File::open(raw_image_path)?;
    let raw_size = raw_image.metadata()?.len();
    let disk_size = raw_size.next_multiple_of(512);

    let bar = multi.add(indicatif::ProgressBar::new(raw_size));
    bar.set_style(
        indicatif::ProgressStyle::with_template(
            "{prefix:>16.bold} [{bar:30}] {bytes}/{total_bytes}",
        )
        .unwrap_or_else(|_| unreachable!())
        .progress_chars("=> "),
    );
    bar.set_prefix("qcow2 image");

    // The L1 table contains the locations of the L2 tables, which contain the locations of the
    // clusters of the disk.
    let l1_entries = disk_size.div_ceil(cluster_size * entries_per_table);
    let l1_clusters = (l1_entries * 8).div_ceil(cluster_size);
    let Ok(l1_entries_u32) = u32::try_from(l1_entries) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the disk image is too large",
        ));
    };

    // The clusters are, in order: the header, the L1 table, each L2 table preceded with the
    // clusters it points to, the reference count blocks, and the reference count table.
    // The header and the L1 table are written last, once their content is known.
    let mut qcow2_image = fs::File::create(qcow2_image_path)?;
    let mut num_clusters = 1 + l1_clusters;
    io::Seek::seek(
        &mut qcow2_image,
        io::SeekFrom::Start(num_clusters * cluster_size),
    )?;

    let cluster_size_usize = usize::try_from(cluster_size).unwrap_or_else(|_| unreachable!());
    let zeroes = vec![0; cluster_size_usize];
    let mut cluster = vec![0; cluster_size_usize];
    let mut l1_table = Vec::<u8>::new();
    let mut remaining = raw_size;
    while remaining != 0 {
        let mut l2_table = Vec::<u8>::with_capacity(cluster_size_usize);
        for _ in 0..entries_per_table {
            if remaining == 0 {
                break;
            }

            // The end of the last cluster is filled with zeroes if it is past the end of the disk.
            let to_read = remaining.min(cluster_size);
            let (data, padding) =
                cluster.split_at_mut(usize::try_from(to_read).unwrap_or_else(|_| unreachable!()));
            io::Read::read_exact(&mut raw_image, data)?;
            padding.fill(0);
            remaining -= to_read;
            bar.inc(to_read);

            // An entry equal to zero indicates that the cluster only contains zeroes.
            let mut entry = 0;
            if cluster != zeroes {
                io::Write::write_all(&mut qcow2_image, &cluster)?;
                entry = (num_clusters * cluster_size) | copied_flag;
                num_clusters += 1;
            }
            l2_table.extend_from_slice(&entry.to_be_bytes());
        }

        // Similarly, there is no need for an L2 table if all its clusters only contain zeroes.
        let mut entry = 0;
        if l2_table.iter().any(|byte| *byte != 0) {
            l2_table.resize(cluster_size_usize, 0);
            io::Write::write_all(&mut qcow2_image, &l2_table)?;
            entry = (num_clusters * cluster_size) | copied_flag;
            num_clusters += 1;
        }
        l1_table.extend_from_slice(&entry.to_be_bytes());
    }

    // The reference counts must also cover the clusters that contain the reference counts.
    let refcount_blocks_start = num_clusters;
    let mut refcount_blocks = 0;
    let mut refcount_table_clusters = 0;
    while refcount_blocks * entries_per_refcount_block
        < refcount_blocks_start + refcount_blocks + refcount_table_clusters
    {
        refcount_blocks += 1;
        refcount_table_clusters = refcount_blocks.div_ceil(entries_per_table);
    }
    num_clusters += refcount_blocks + refcount_table_clusters;

    // All the clusters are used exactly once.
    let mut refcount_table = Vec::<u8>::new();
    for block in 0..refcount_blocks {
        let used_entries =
            (num_clusters - block * entries_per_refcount_block).min(entries_per_refcount_block);
        let mut refcount_block = 1u16
            .to_be_bytes()
            .repeat(usize::try_from(used_entries).unwrap_or_else(|_| unreachable!()));
        refcount_block.resize(cluster_size_usize, 0);
        io::Write::write_all(&mut qcow2_image, &refcount_block)?;
        refcount_table
            .extend_from_slice(&((refcount_blocks_start + block) * cluster_size).to_be_bytes());
    }
    refcount_table.resize(refcount_table.len().next_multiple_of(cluster_size_usize), 0);
    io::Write::write_all(&mut qcow2_image, &refcount_table)?;

    let mut header = Vec::<u8>::with_capacity(cluster_size_usize);
    header.extend_from_slice(b"QFI\xfb");
    header.extend_from_slice(&3u32.to_be_bytes()); // Version.
    header.extend_from_slice(&0u64.to_be_bytes()); // Offset of the name of the backing file.
    header.extend_from_slice(&0u32.to_be_bytes()); // Length of the name of the backing file.
    header.extend_from_slice(&cluster_bits.to_be_bytes());
    header.extend_from_slice(&disk_size.to_be_bytes());
    header.extend_from_slice(&0u32.to_be_bytes()); // Encryption method.
    header.extend_from_slice(&l1_entries_u32.to_be_bytes());
    header.extend_from_slice(&cluster_size.to_be_bytes()); // Offset of the L1 table.
    header.extend_from_slice(
        &((refcount_blocks_start + refcount_blocks) * cluster_size).to_be_bytes(),
    );
    header.extend_from_slice(
        &u32::try_from(refcount_table_clusters)
            .unwrap_or_else(|_| {
                // The number of L1 entries fits in 32 bits, and there are fewer clusters of the
                // reference count table than there are L1 entries.
                unreachable!()
            })
            .to_be_bytes(),
    );
    header.extend_from_slice(&0u32.to_be_bytes()); // Number of snapshots.
    header.extend_from_slice(&0u64.to_be_bytes()); // Offset of the snapshots table.
    header.extend_from_slice(&0u64.to_be_bytes()); // Incompatible features.
    header.extend_from_slice(&0u64.to_be_bytes()); // Compatible features.
    header.extend_from_slice(&0u64.to_be_bytes()); // Auto-clear features.
    header.extend_from_slice(&4u32.to_be_bytes()); // Reference counts have `1 << 4` bits.
    header.extend_from_slice(&104u32.to_be_bytes()); // Length of the header.
    // What follows is the list of header extensions. Zeroes indicate the end of the list.
    header.resize(cluster_size_usize, 0);

    l1_table.resize(l1_table.len().next_multiple_of(cluster_size_usize), 0);
    io::Seek::seek(&mut qcow2_image, io::SeekFrom::Start(cluster_size))?;
    io::Write::write_all(&mut qcow2_image, &l1_table)?;
    io::Seek::seek(&mut qcow2_image, io::SeekFrom::Start(0))?;
    io::Write::write_all(&mut qcow2_image, &header)?;
    qcow2_image.sync_data()?;
    bar.finish();
    Ok(())
}
