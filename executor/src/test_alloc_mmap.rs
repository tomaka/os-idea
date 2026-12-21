//! Allocator that obtains memory directly from the kernel through `mmap`. Only used in tests.
//!
//! Supports Linux and macOS.

#![cfg(test)]

use core::{
    alloc::{AllocError, Allocator, Layout},
    ptr::{self, NonNull},
};

/// Implementation of [`Allocator`] where each allocation is a separate anonymous memory
/// mapping obtained through the `mmap` system call.
///
/// Allocations are always aligned to the page size (at least 4096 bytes), and alignments larger
/// than 4096 bytes are not supported.
///
/// Note that the [`Allocator::shrink`] function is very slow as it is expected to be
/// never called.
///
/// On macOS, executable allocations are mapped with `MAP_JIT`, and must only be written within
/// [`Mmap::with_jit_write_access`].
#[derive(Clone, Copy)]
pub struct Mmap {
    /// Protection flags passed to `mmap`.
    prot: usize,
}

impl Mmap {
    const PROT_READ: usize = 0x1;
    const PROT_WRITE: usize = 0x2;
    const PROT_EXEC: usize = 0x4;
    #[cfg(target_os = "linux")]
    const MAP_PRIVATE: usize = 0x02;
    #[cfg(target_os = "linux")]
    const MAP_ANONYMOUS: usize = 0x20;
    #[cfg(target_os = "linux")]
    const MREMAP_MAYMOVE: usize = 0x1;
    const PAGE_SIZE: usize = 4096;

    /// Returns an allocator whose allocations are readable and writable.
    #[inline]
    pub fn read_write() -> Self {
        Mmap {
            prot: Self::PROT_READ | Self::PROT_WRITE,
        }
    }

    /// Returns an allocator whose allocations are readable, writable, and executable.
    ///
    /// On macOS, the allocations must only be written within [`Mmap::with_jit_write_access`].
    // TODO: memory that is both writable and executable is a security weakness; add a way to
    // switch allocations from writable to executable once their content has been written
    #[inline]
    pub fn read_write_exec() -> Self {
        Mmap {
            prot: Self::PROT_READ | Self::PROT_WRITE | Self::PROT_EXEC,
        }
    }

    /// Calls `f` with `self` as parameter and returns its output. While `f` runs, the current
    /// thread can write to the executable allocations, but can't execute them.
    ///
    /// On macOS, memory that is both writable and executable must be mapped with `MAP_JIT`,
    /// and each thread can either write to it or execute it, but not both at the same time.
    /// This function makes it writable for the current thread with
    /// `pthread_jit_write_protect_np`, calls `f`, then makes it executable again. On other
    /// platforms, it simply calls `f`.
    pub fn with_jit_write_access<T>(self, f: impl FnOnce(Self) -> T) -> T {
        // SAFETY: this function only changes the permissions of the `MAP_JIT` mappings for
        // the current thread.
        #[cfg(target_os = "macos")]
        unsafe {
            libc::pthread_jit_write_protect_np(0)
        };
        let output = f(self);
        // SAFETY: same as above.
        #[cfg(target_os = "macos")]
        unsafe {
            libc::pthread_jit_write_protect_np(1)
        };
        output
    }
}

// SAFETY: every allocation is a distinct memory mapping that remains valid until it is passed
// to `deallocate`, and copying an `Mmap` produces an allocator that can deallocate the
// allocations of the original.
unsafe impl Allocator for Mmap {
    fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
        if layout.align() > Self::PAGE_SIZE {
            return Err(AllocError);
        }

        if layout.size() == 0 {
            let dangling = NonNull::new(ptr::without_provenance_mut::<u8>(layout.align()))
                .unwrap_or_else(|| unreachable!());
            return Ok(NonNull::slice_from_raw_parts(dangling, 0));
        }

        // SAFETY: an anonymous mapping at an address chosen by the kernel doesn't affect any
        // existing memory.
        #[cfg(target_os = "linux")]
        let addr = unsafe {
            syscalls::syscall!(
                syscalls::Sysno::mmap,
                0usize,
                layout.size(),
                self.prot,
                Self::MAP_PRIVATE | Self::MAP_ANONYMOUS,
                usize::MAX, // fd = -1
                0usize
            )
        }
        .map_err(|_| AllocError)?;

        // SAFETY: an anonymous mapping at an address chosen by the kernel doesn't affect any
        // existing memory.
        #[cfg(target_os = "macos")]
        let addr = {
            let jit_flag = if self.prot & Self::PROT_EXEC != 0 {
                libc::MAP_JIT
            } else {
                0
            };
            let prot = libc::c_int::try_from(self.prot).unwrap_or_else(|_| unreachable!());
            let addr = unsafe {
                libc::mmap(
                    ptr::null_mut(),
                    layout.size(),
                    prot,
                    libc::MAP_PRIVATE | libc::MAP_ANON | jit_flag,
                    -1,
                    0,
                )
            };
            if addr == libc::MAP_FAILED {
                return Err(AllocError);
            }
            addr.expose_provenance()
        };

        let ptr = NonNull::new(ptr::with_exposed_provenance_mut::<u8>(addr)).ok_or(AllocError)?;
        Ok(NonNull::slice_from_raw_parts(ptr, layout.size()))
    }

    #[inline]
    fn allocate_zeroed(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
        // Anonymous mappings are always zero-filled by the kernel.
        self.allocate(layout)
    }

    unsafe fn deallocate(&self, ptr: NonNull<u8>, layout: Layout) {
        if layout.size() == 0 {
            return;
        }

        // SAFETY: the caller guarantees that `ptr` and `layout` designate a mapping that we
        // have returned in `allocate`.
        #[cfg(target_os = "linux")]
        unsafe {
            let _ = syscalls::syscall!(
                syscalls::Sysno::munmap,
                ptr.as_ptr().expose_provenance(),
                layout.size()
            );
        }
        // SAFETY: same as above.
        #[cfg(target_os = "macos")]
        unsafe {
            libc::munmap(ptr.as_ptr().cast(), layout.size());
        }
    }

    // macOS doesn't have `mremap`, and uses the default implementations of `grow`,
    // `grow_zeroed`, and `shrink`, which allocate a new mapping and copy the content.

    #[cfg(target_os = "linux")]
    unsafe fn grow(
        &self,
        ptr: NonNull<u8>,
        old_layout: Layout,
        new_layout: Layout,
    ) -> Result<NonNull<[u8]>, AllocError> {
        if new_layout.align() > Self::PAGE_SIZE {
            return Err(AllocError);
        }

        // Zero-sized allocations aren't backed by a mapping, and passing an old size of 0 to
        // `mremap` has a special meaning.
        if old_layout.size() == 0 {
            return self.allocate(new_layout);
        }

        // SAFETY: the caller guarantees that `ptr` and `old_layout` designate a mapping that we
        // have returned in `allocate`, and `MREMAP_MAYMOVE` lets the kernel pick a new address
        // that doesn't overlap any existing memory.
        let addr = unsafe {
            syscalls::syscall!(
                syscalls::Sysno::mremap,
                ptr.as_ptr().expose_provenance(),
                old_layout.size(),
                new_layout.size(),
                Self::MREMAP_MAYMOVE
            )
        }
        .map_err(|_| AllocError)?;

        let ptr = NonNull::new(ptr::with_exposed_provenance_mut::<u8>(addr)).ok_or(AllocError)?;
        Ok(NonNull::slice_from_raw_parts(ptr, new_layout.size()))
    }

    #[cfg(target_os = "linux")]
    #[inline]
    unsafe fn grow_zeroed(
        &self,
        ptr: NonNull<u8>,
        old_layout: Layout,
        new_layout: Layout,
    ) -> Result<NonNull<[u8]>, AllocError> {
        // Pages added by `mremap` are zero-filled by the kernel. The bytes after the old size
        // within the last page of the original mapping are also zero, because `allocate` and
        // `grow` return exactly the requested size, meaning that these bytes have never been
        // written to, and `shrink` zeroes them.
        // SAFETY: the requirements are the same as the ones of `grow`.
        unsafe { self.grow(ptr, old_layout, new_layout) }
    }

    #[cfg(target_os = "linux")]
    unsafe fn shrink(
        &self,
        ptr: NonNull<u8>,
        old_layout: Layout,
        new_layout: Layout,
    ) -> Result<NonNull<[u8]>, AllocError> {
        if new_layout.align() > Self::PAGE_SIZE {
            return Err(AllocError);
        }

        if new_layout.size() == 0 {
            // SAFETY: the caller guarantees that `ptr` and `old_layout` designate an allocation
            // that we have returned in `allocate`.
            unsafe { self.deallocate(ptr, old_layout) };
            let dangling = NonNull::new(ptr::without_provenance_mut::<u8>(new_layout.align()))
                .unwrap_or_else(|| unreachable!());
            return Ok(NonNull::slice_from_raw_parts(dangling, 0));
        }

        // Zero the bytes after the new size, so that `grow_zeroed` can assume that the bytes
        // after the new size within the last remaining page are zero. This is done before
        // shrinking the mapping, as the size of a page isn't necessarily 4096 bytes (it can for
        // example be 16 kiB or 64 kiB on AArch64), meaning that we don't know which of these
        // bytes remain mapped afterwards.
        // TODO: if `mremap` fails, these bytes stay zeroed, while `Allocator::shrink` requires
        // the content to be unaltered on failure; shrinking in place only fails in extreme
        // conditions, such as when reaching the limit of the number of mappings
        let new_size = new_layout.size();
        // SAFETY: `new_size..old_layout.size()` is within the bounds of the old allocation.
        unsafe {
            ptr.add(new_size)
                .write_bytes(0, old_layout.size() - new_size);
        }

        // `old_layout.size()` can't be 0, as it is superior or equal to `new_layout.size()`.
        // SAFETY: the caller guarantees that `ptr` and `old_layout` designate a mapping that we
        // have returned in `allocate`. Without `MREMAP_MAYMOVE`, the mapping is shrunk in place
        // by unmapping its trailing pages.
        unsafe {
            syscalls::syscall!(
                syscalls::Sysno::mremap,
                ptr.as_ptr().expose_provenance(),
                old_layout.size(),
                new_size,
                0usize
            )
        }
        .map_err(|_| AllocError)?;

        Ok(NonNull::slice_from_raw_parts(ptr, new_size))
    }
}
