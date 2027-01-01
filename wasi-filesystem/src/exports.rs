// Copyright 2026  Pierre Krieger

//! Functions called by the program. See the documentation of the crate.

use crate::{
    Errno,
    filesystem::{Filesystem, MAX_TRANSFER_LEN, Metadata, OpenOptions, SeekFrom},
    program_memory::{self, Buffers},
};
use alloc::{string::String, vec, vec::Vec};
use core::cell::RefCell;

#[global_allocator]
static ALLOCATOR: dlmalloc::GlobalDlmalloc = dlmalloc::GlobalDlmalloc;

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    core::arch::wasm32::unreachable()
}

/// `None` until `initialize` is called.
static FILESYSTEM: SingleThreaded<RefCell<Option<Filesystem>>> = SingleThreaded(RefCell::new(None));

/// Makes it possible to put any type in a `static`.
struct SingleThreaded<T>(T);

// SAFETY: programs that have multiple threads aren't supported.
unsafe impl<T> Sync for SingleThreaded<T> {}

/// Calls `operation`, and converts its outcome to the return value of a WASI function.
fn run(operation: impl FnOnce(&mut Filesystem) -> Result<(), Errno>) -> u32 {
    let mut filesystem = FILESYSTEM.0.borrow_mut();
    let Some(filesystem) = &mut *filesystem else {
        unreachable!()
    };
    match operation(filesystem) {
        Ok(()) => 0,
        Err(Errno(code)) => u32::from(code),
    }
}

/// Reads a path from the memory of the program.
fn read_path(address: u32, len: u32) -> Result<String, Errno> {
    // Arbitrary limit that prevents a wrong length from using all the memory.
    let len = usize::try_from(len)
        .ok()
        .filter(|len| *len <= 65536)
        .ok_or(Errno::NAMETOOLONG)?;
    let mut path = vec![0; len];
    program_memory::read(address, &mut path);
    String::from_utf8(path).map_err(|_| Errno::ILSEQ)
}

/// Difference in nanoseconds between the TAI time that the interfaces use and the UTC time that WASI
/// expects. Must be the same as the one that `wasi-to-redshirt` uses for the clock.
// TODO: this is only correct as long as no new leap second is announced
const TAI_UTC_OFFSET: u64 = 37_000_000_000;

/// Calls `set` with the modification date that the parameters of `fd_filestat_set_times` or
/// `path_filestat_set_times` ask for, or `None` for the current date. The date of the last access is
/// ignored, as it isn't stored.
fn set_modification_date(
    modification: u64,
    flags: u32,
    set: impl FnOnce(Option<u64>) -> Result<(), Errno>,
) -> Result<(), Errno> {
    match flags {
        // Bits 0 and 1, and bits 2 and 3, can't be used together.
        flags if flags >= 1 << 4 || flags & 0b11 == 0b11 || flags & 0b1100 == 0b1100 => {
            Err(Errno::INVAL)
        }
        flags if flags & (1 << 2) != 0 => set(Some(modification.saturating_add(TAI_UTC_OFFSET))),
        flags if flags & (1 << 3) != 0 => set(None),
        _ => Ok(()),
    }
}

/// Writes a `filestat` in the memory of the program. If `unstable` is `true`, uses the layout of
/// WASI preview 0.
fn write_metadata(address: u32, metadata: &Metadata, unstable: bool) {
    // The dates of the last access and of the last status change are always 0, as they aren't known,
    // and there is always one link.
    let modified = metadata
        .modified
        .saturating_sub(TAI_UTC_OFFSET)
        .to_le_bytes();
    let mut buffer = [0; 64];
    buffer[0..8].copy_from_slice(&metadata.device.to_le_bytes());
    buffer[8..16].copy_from_slice(&metadata.inode.to_le_bytes());
    buffer[16] = if metadata.is_directory { 3 } else { 4 };
    let len = if unstable {
        buffer[20..24].copy_from_slice(&1u32.to_le_bytes());
        buffer[24..32].copy_from_slice(&metadata.size.to_le_bytes());
        buffer[40..48].copy_from_slice(&modified);
        56
    } else {
        buffer[24..32].copy_from_slice(&1u64.to_le_bytes());
        buffer[32..40].copy_from_slice(&metadata.size.to_le_bytes());
        buffer[48..56].copy_from_slice(&modified);
        64
    };
    program_memory::write(address, &buffer[..len]);
}

/// Common implementation of the functions that read a file.
fn read(fd: u32, buffers: u32, num_buffers: u32, offset: Option<u64>, out_len: u32) -> u32 {
    run(|filesystem| {
        let buffers = Buffers::from_program(buffers, num_buffers, MAX_TRANSFER_LEN);
        let data = filesystem.read(fd, offset, buffers.len())?;
        buffers.scatter(&data);
        let len = u32::try_from(data.len()).unwrap_or_else(|_| unreachable!());
        program_memory::write(out_len, &len.to_le_bytes());
        Ok(())
    })
}

/// Common implementation of the functions that write to a file.
fn write(fd: u32, buffers: u32, num_buffers: u32, offset: Option<u64>, out_len: u32) -> u32 {
    run(|filesystem| {
        // Avoids reading the data for nothing, in particular when the program writes to its standard
        // output.
        filesystem.descriptor_status(fd)?;
        let data = Buffers::from_program(buffers, num_buffers, MAX_TRANSFER_LEN).gather();
        filesystem.write(fd, offset, &data)?;
        let len = u32::try_from(data.len()).unwrap_or_else(|_| unreachable!());
        program_memory::write(out_len, &len.to_le_bytes());
        Ok(())
    })
}

#[unsafe(no_mangle)]
extern "C" fn initialize() {
    *FILESYSTEM.0.borrow_mut() = Some(Filesystem::new());
}

#[unsafe(no_mangle)]
extern "C" fn poll_descriptor(fd: u32) -> u32 {
    // Files and directories are always ready.
    run(|filesystem| filesystem.descriptor_status(fd).map(|_| ()))
}

#[unsafe(no_mangle)]
extern "C" fn fd_advise(fd: u32, _offset: u64, _len: u64, _advice: u32) -> u32 {
    run(|filesystem| filesystem.descriptor_status(fd).map(|_| ()))
}

#[unsafe(no_mangle)]
extern "C" fn fd_allocate(fd: u32, offset: u64, len: u64) -> u32 {
    run(|filesystem| {
        let size = offset.checked_add(len).ok_or(Errno::FBIG)?;
        filesystem.set_size(fd, size, true)
    })
}

#[unsafe(no_mangle)]
extern "C" fn fd_close(fd: u32) -> u32 {
    run(|filesystem| filesystem.close(fd))
}

#[unsafe(no_mangle)]
extern "C" fn fd_datasync(fd: u32) -> u32 {
    run(|filesystem| filesystem.flush(fd))
}

#[unsafe(no_mangle)]
extern "C" fn fd_fdstat_get(fd: u32, out: u32) -> u32 {
    run(|filesystem| {
        let status = filesystem.descriptor_status(fd)?;
        let mut buffer = [0; 24];
        buffer[0] = if status.is_directory { 3 } else { 4 };
        buffer[2..4].copy_from_slice(&status.flags.to_le_bytes());
        buffer[8..16].copy_from_slice(&status.rights.to_le_bytes());
        buffer[16..24].copy_from_slice(&status.inheriting_rights.to_le_bytes());
        program_memory::write(out, &buffer);
        Ok(())
    })
}

#[unsafe(no_mangle)]
extern "C" fn fd_fdstat_set_flags(fd: u32, flags: u32) -> u32 {
    run(|filesystem| {
        let flags = u16::try_from(flags)
            .ok()
            .filter(|flags| *flags < 1 << 5)
            .ok_or(Errno::INVAL)?;
        filesystem.set_flags(fd, flags)
    })
}

#[unsafe(no_mangle)]
extern "C" fn fd_fdstat_set_rights(fd: u32, rights: u64, inheriting_rights: u64) -> u32 {
    run(|filesystem| filesystem.set_rights(fd, rights, inheriting_rights))
}

#[unsafe(no_mangle)]
extern "C" fn fd_filestat_get(fd: u32, out: u32) -> u32 {
    run(|filesystem| {
        write_metadata(out, &filesystem.descriptor_metadata(fd)?, false);
        Ok(())
    })
}

#[unsafe(no_mangle)]
extern "C" fn fd_filestat_get_unstable(fd: u32, out: u32) -> u32 {
    run(|filesystem| {
        write_metadata(out, &filesystem.descriptor_metadata(fd)?, true);
        Ok(())
    })
}

#[unsafe(no_mangle)]
extern "C" fn fd_filestat_set_size(fd: u32, size: u64) -> u32 {
    run(|filesystem| filesystem.set_size(fd, size, false))
}

#[unsafe(no_mangle)]
extern "C" fn fd_filestat_set_times(fd: u32, _access: u64, modification: u64, flags: u32) -> u32 {
    run(|filesystem| {
        filesystem.descriptor_status(fd)?;
        set_modification_date(modification, flags, |modified| {
            filesystem.set_descriptor_date(fd, modified)
        })
    })
}

#[unsafe(no_mangle)]
extern "C" fn fd_pread(fd: u32, buffers: u32, num_buffers: u32, offset: u64, out_len: u32) -> u32 {
    read(fd, buffers, num_buffers, Some(offset), out_len)
}

#[unsafe(no_mangle)]
extern "C" fn fd_prestat_get(fd: u32, out: u32) -> u32 {
    // Only the root directory is initially open.
    run(|filesystem| {
        if fd != 3 || !filesystem.descriptor_status(fd)?.is_directory {
            return Err(Errno::BADF);
        }
        // Tag 0, for a directory, then the length of its name.
        program_memory::write(out, &[0, 0, 0, 0, 1, 0, 0, 0]);
        Ok(())
    })
}

#[unsafe(no_mangle)]
extern "C" fn fd_prestat_dir_name(fd: u32, out: u32, len: u32) -> u32 {
    run(|filesystem| {
        if fd != 3 || !filesystem.descriptor_status(fd)?.is_directory {
            return Err(Errno::BADF);
        }
        if len < 1 {
            return Err(Errno::NAMETOOLONG);
        }
        program_memory::write(out, b"/");
        Ok(())
    })
}

#[unsafe(no_mangle)]
extern "C" fn fd_pwrite(fd: u32, buffers: u32, num_buffers: u32, offset: u64, out_len: u32) -> u32 {
    write(fd, buffers, num_buffers, Some(offset), out_len)
}

#[unsafe(no_mangle)]
extern "C" fn fd_read(fd: u32, buffers: u32, num_buffers: u32, out_len: u32) -> u32 {
    read(fd, buffers, num_buffers, None, out_len)
}

#[unsafe(no_mangle)]
extern "C" fn fd_readdir(fd: u32, buffer: u32, len: u32, cookie: u64, out_len: u32) -> u32 {
    run(|filesystem| {
        let len = usize::try_from(len).unwrap_or(usize::MAX);
        // The last entry is truncated if there isn't enough space, in which case the program asks for
        // it again with a larger buffer.
        let mut data = Vec::new();
        for (entry, next_cookie) in filesystem
            .read_directory(fd, cookie)?
            .zip(cookie.saturating_add(1)..)
        {
            if data.len() >= len {
                break;
            }
            data.extend_from_slice(&next_cookie.to_le_bytes());
            data.extend_from_slice(&entry.inode.to_le_bytes());
            // The names come from this crate or from the interface, and are thus always smaller than the
            // memory.
            let name_len = u32::try_from(entry.name.len()).unwrap_or_else(|_| unreachable!());
            data.extend_from_slice(&name_len.to_le_bytes());
            data.extend_from_slice(&[if entry.is_directory { 3 } else { 4 }, 0, 0, 0]);
            data.extend_from_slice(entry.name.as_bytes());
        }
        data.truncate(len);
        program_memory::write(buffer, &data);
        let data_len = u32::try_from(data.len()).unwrap_or_else(|_| unreachable!());
        program_memory::write(out_len, &data_len.to_le_bytes());
        Ok(())
    })
}

#[unsafe(no_mangle)]
extern "C" fn fd_renumber(from: u32, to: u32) -> u32 {
    run(|filesystem| filesystem.renumber(from, to))
}

#[unsafe(no_mangle)]
extern "C" fn fd_seek(fd: u32, offset: i64, whence: u32, out: u32) -> u32 {
    run(|filesystem| {
        let from = match whence {
            0 => SeekFrom::Start,
            1 => SeekFrom::Current,
            2 => SeekFrom::End,
            _ => return Err(Errno::INVAL),
        };
        let position = filesystem.seek(fd, offset, from)?;
        program_memory::write(out, &position.to_le_bytes());
        Ok(())
    })
}

#[unsafe(no_mangle)]
extern "C" fn fd_seek_unstable(fd: u32, offset: i64, whence: u32, out: u32) -> u32 {
    run(|filesystem| {
        let from = match whence {
            0 => SeekFrom::Current,
            1 => SeekFrom::End,
            2 => SeekFrom::Start,
            _ => return Err(Errno::INVAL),
        };
        let position = filesystem.seek(fd, offset, from)?;
        program_memory::write(out, &position.to_le_bytes());
        Ok(())
    })
}

#[unsafe(no_mangle)]
extern "C" fn fd_sync(fd: u32) -> u32 {
    run(|filesystem| filesystem.flush(fd))
}

#[unsafe(no_mangle)]
extern "C" fn fd_tell(fd: u32, out: u32) -> u32 {
    run(|filesystem| {
        let position = filesystem.seek(fd, 0, SeekFrom::Current)?;
        program_memory::write(out, &position.to_le_bytes());
        Ok(())
    })
}

#[unsafe(no_mangle)]
extern "C" fn fd_write(fd: u32, buffers: u32, num_buffers: u32, out_len: u32) -> u32 {
    write(fd, buffers, num_buffers, None, out_len)
}

#[unsafe(no_mangle)]
extern "C" fn path_create_directory(fd: u32, path: u32, path_len: u32) -> u32 {
    run(|filesystem| filesystem.create_directory(fd, &read_path(path, path_len)?))
}

#[unsafe(no_mangle)]
extern "C" fn path_filestat_get(
    fd: u32,
    _lookup_flags: u32,
    path: u32,
    path_len: u32,
    out: u32,
) -> u32 {
    run(|filesystem| {
        let metadata = filesystem.path_metadata(fd, &read_path(path, path_len)?)?;
        write_metadata(out, &metadata, false);
        Ok(())
    })
}

#[unsafe(no_mangle)]
extern "C" fn path_filestat_get_unstable(
    fd: u32,
    _lookup_flags: u32,
    path: u32,
    path_len: u32,
    out: u32,
) -> u32 {
    run(|filesystem| {
        let metadata = filesystem.path_metadata(fd, &read_path(path, path_len)?)?;
        write_metadata(out, &metadata, true);
        Ok(())
    })
}

#[unsafe(no_mangle)]
extern "C" fn path_filestat_set_times(
    fd: u32,
    _lookup_flags: u32,
    path: u32,
    path_len: u32,
    _access: u64,
    modification: u64,
    flags: u32,
) -> u32 {
    run(|filesystem| {
        let path = read_path(path, path_len)?;
        if flags & 0b1100 == 0 {
            filesystem.path_metadata(fd, &path)?;
        }
        set_modification_date(modification, flags, |modified| {
            filesystem.set_path_date(fd, &path, modified)
        })
    })
}

#[unsafe(no_mangle)]
extern "C" fn path_link(
    old_fd: u32,
    _old_lookup_flags: u32,
    old_path: u32,
    old_path_len: u32,
    _new_fd: u32,
    _new_path: u32,
    _new_path_len: u32,
) -> u32 {
    run(|filesystem| {
        filesystem.path_metadata(old_fd, &read_path(old_path, old_path_len)?)?;
        Err(Errno::NOTSUP)
    })
}

#[unsafe(no_mangle)]
extern "C" fn path_open(
    fd: u32,
    _lookup_flags: u32,
    path: u32,
    path_len: u32,
    open_flags: u32,
    rights: u64,
    inheriting_rights: u64,
    flags: u32,
    out: u32,
) -> u32 {
    run(|filesystem| {
        let flags = u16::try_from(flags)
            .ok()
            .filter(|flags| *flags < 1 << 5)
            .ok_or(Errno::INVAL)?;
        let fd = filesystem.open(
            fd,
            &read_path(path, path_len)?,
            OpenOptions {
                create: open_flags & (1 << 0) != 0,
                directory: open_flags & (1 << 1) != 0,
                exclusive: open_flags & (1 << 2) != 0,
                truncate: open_flags & (1 << 3) != 0,
                flags,
                rights,
                inheriting_rights,
            },
        )?;
        program_memory::write(out, &fd.to_le_bytes());
        Ok(())
    })
}

#[unsafe(no_mangle)]
extern "C" fn path_readlink(
    fd: u32,
    path: u32,
    path_len: u32,
    _buffer: u32,
    _buffer_len: u32,
    _out_len: u32,
) -> u32 {
    run(|filesystem| {
        filesystem.path_metadata(fd, &read_path(path, path_len)?)?;
        // Nothing is ever a symbolic link.
        Err(Errno::INVAL)
    })
}

#[unsafe(no_mangle)]
extern "C" fn path_remove_directory(fd: u32, path: u32, path_len: u32) -> u32 {
    run(|filesystem| filesystem.remove(fd, &read_path(path, path_len)?, true))
}

#[unsafe(no_mangle)]
extern "C" fn path_rename(
    old_fd: u32,
    old_path: u32,
    old_path_len: u32,
    new_fd: u32,
    new_path: u32,
    new_path_len: u32,
) -> u32 {
    run(|filesystem| {
        filesystem.rename(
            old_fd,
            &read_path(old_path, old_path_len)?,
            new_fd,
            &read_path(new_path, new_path_len)?,
        )
    })
}

#[unsafe(no_mangle)]
extern "C" fn path_symlink(
    _target: u32,
    _target_len: u32,
    fd: u32,
    _path: u32,
    _path_len: u32,
) -> u32 {
    run(|filesystem| {
        filesystem.descriptor_status(fd)?;
        Err(Errno::NOTSUP)
    })
}

#[unsafe(no_mangle)]
extern "C" fn path_unlink_file(fd: u32, path: u32, path_len: u32) -> u32 {
    run(|filesystem| filesystem.remove(fd, &read_path(path, path_len)?, false))
}
