//! Global allocator that lets threads keep the memory that they free, in order to reuse it without
//! synchronizing with the other threads, and choose where their memory comes from.
//!
//! The allocator of musl uses a single lock for the entire process, which makes threads that
//! allocate a lot, such as the ones that compile programs, spend most of their time waiting for each
//! other.
//!
//! Additionally, Cranelift only supports the global allocator. Threads can thus provide an
//! implementation of [`Allocator`] that is used instead of [`System`] for everything that they
//! allocate, which makes it possible to measure how much memory the compilation uses.
//!
//! By default, threads directly use [`System`]. Threads opt in by calling [`ThreadCache::enable`].
//!
//! As memory can be freed by a different thread than the one that has allocated it, or after its
//! [`ThreadCache`] has been destroyed, each allocation is preceded with a [`Header`].

use core::{
    alloc::{Allocator, GlobalAlloc, Layout},
    cell::Cell,
    mem,
    ptr::{self, NonNull},
};
use std::alloc::System;

/// Allocator to use as the global allocator.
pub struct CachedAlloc;

#[global_allocator]
static GLOBAL: CachedAlloc = CachedAlloc;

/// Allocator that an allocation comes from, or `None` for [`System`]. Found right before the address
/// returned to the user.
#[derive(Clone, Copy)]
struct Header(Option<&'static (dyn Allocator + Sync)>);

// The header must fit in the padding added by `layout_with_header`.
const _: () = assert!(mem::size_of::<Header>() <= 16 && mem::align_of::<Header>() <= 16);

/// Number of classes. The largest class is 1 MiB, and larger allocations are never cached.
const NUM_CLASSES: usize = 60;

/// Blocks of memory that have been freed by a thread.
struct FreeBlocks {
    /// `true` if a [`ThreadCache`] exists on this thread. If `false`, all the lists are empty.
    enabled: Cell<bool>,
    /// Where the new blocks come from. The blocks in the lists might come from somewhere else.
    source: Cell<Header>,
    /// For each class, the first block of a linked list and the number of blocks in the list. Each
    /// block starts with a pointer to the next one, which is after the header.
    lists: [Cell<(*mut u8, usize)>; NUM_CLASSES],
}

std::thread_local! {
    // This doesn't need to be initialized nor destroyed, and accessing it thus never allocates.
    static FREE_BLOCKS: FreeBlocks = const {
        FreeBlocks {
            enabled: Cell::new(false),
            source: Cell::new(Header(None)),
            lists: [const { Cell::new((ptr::null_mut(), 0)) }; NUM_CLASSES],
        }
    };
}

/// As long as this object is alive, the current thread keeps the memory that it frees in order to
/// reuse it later, and allocates its memory with a specific allocator. Destroying it frees the memory
/// that is being kept for good.
pub struct ThreadCache {
    /// The object must be destroyed by the thread that has created it.
    _not_send: core::marker::PhantomData<*mut u8>,
}

impl ThreadCache {
    /// Enables the cache of the current thread. The memory comes from `source`.
    ///
    /// If `source` fails to allocate, the process is most likely going to abort.
    ///
    /// # Panic
    ///
    /// Panics if the cache of the current thread is already enabled.
    pub fn enable(source: &'static (dyn Allocator + Sync)) -> Self {
        FREE_BLOCKS.with(|blocks| {
            assert!(!blocks.enabled.replace(true));
            blocks.source.set(Header(Some(source)));
        });
        ThreadCache {
            _not_send: core::marker::PhantomData,
        }
    }

    /// Frees for good the memory that is being kept.
    pub fn clear(&self) {
        FREE_BLOCKS.with(|blocks| {
            for (class, list) in blocks.lists.iter().enumerate() {
                let (mut block, _) = list.replace((ptr::null_mut(), 0));
                while !block.is_null() {
                    // SAFETY: the blocks of the list start with a pointer to the next one. The block
                    // has been allocated by `alloc_block` with this layout, and is no longer used.
                    unsafe {
                        let next = block.cast::<*mut u8>().read();
                        dealloc_block(block, class_layout(class));
                        block = next;
                    }
                }
            }
        });
    }
}

impl Drop for ThreadCache {
    fn drop(&mut self) {
        FREE_BLOCKS.with(|blocks| {
            blocks.enabled.set(false);
            blocks.source.set(Header(None));
        });
        self.clear();
    }
}

/// Returns the layout of an allocation including its header, and the offset of the address returned
/// to the user. Returns `None` if the allocation is too large.
#[inline]
fn layout_with_header(layout: Layout) -> Option<(Layout, usize)> {
    let align = layout.align().max(16);
    let size = layout.size().checked_add(align)?;
    Some((Layout::from_size_align(size, align).ok()?, align))
}

/// Allocates memory from the given source, bypassing the cache.
fn alloc_block(source: Header, layout: Layout, zeroed: bool) -> *mut u8 {
    let Some((full_layout, offset)) = layout_with_header(layout) else {
        return ptr::null_mut();
    };
    let block = match source.0 {
        Some(source) if zeroed => source
            .allocate_zeroed(full_layout)
            .map_or(ptr::null_mut(), |block| block.cast::<u8>().as_ptr()),
        Some(source) => source
            .allocate(full_layout)
            .map_or(ptr::null_mut(), |block| block.cast::<u8>().as_ptr()),
        // SAFETY: the size isn't zero, as it includes the header.
        None if zeroed => unsafe { System.alloc_zeroed(full_layout) },
        // SAFETY: same as above.
        None => unsafe { System.alloc(full_layout) },
    };
    if block.is_null() {
        return block;
    }
    // SAFETY: `offset` is at least the size of the header, is a multiple of its alignment, and is
    // less than the size of the block.
    unsafe {
        let ptr = block.add(offset);
        ptr.cast::<Header>().sub(1).write(source);
        ptr
    }
}

/// Frees memory, bypassing the cache.
///
/// # Safety
///
/// `ptr` must have been returned by [`alloc_block`] or [`realloc_block`] with the given layout, and
/// must no longer be used.
unsafe fn dealloc_block(ptr: *mut u8, layout: Layout) {
    // The allocation would have failed if `None`.
    let (full_layout, offset) = layout_with_header(layout).unwrap_or_else(|| unreachable!());
    // SAFETY: `alloc_block` has written the header, and has allocated the block with this layout.
    unsafe {
        let block = ptr.sub(offset);
        match ptr.cast::<Header>().sub(1).read().0 {
            Some(source) => source.deallocate(NonNull::new_unchecked(block), full_layout),
            None => System.dealloc(block, full_layout),
        }
    }
}

/// Changes the size of an allocation, bypassing the cache. The memory still comes from the same
/// source.
///
/// # Safety
///
/// Same as [`dealloc_block`], except that the memory remains valid if a null pointer is returned.
/// `new_layout` must have the same alignment as `layout`.
unsafe fn realloc_block(ptr: *mut u8, layout: Layout, new_layout: Layout) -> *mut u8 {
    // The allocation would have failed if `None`.
    let (full_layout, offset) = layout_with_header(layout).unwrap_or_else(|| unreachable!());
    let Some((new_full_layout, _)) = layout_with_header(new_layout) else {
        return ptr::null_mut();
    };
    // SAFETY: `alloc_block` has written the header, and has allocated the block with this layout.
    // The header is preserved, as it is part of the content of the block.
    unsafe {
        let block = ptr.sub(offset);
        let new_block = match ptr.cast::<Header>().sub(1).read().0 {
            Some(source) => {
                let block = NonNull::new_unchecked(block);
                if new_full_layout.size() >= full_layout.size() {
                    source.grow(block, full_layout, new_full_layout)
                } else {
                    source.shrink(block, full_layout, new_full_layout)
                }
                .map_or(ptr::null_mut(), |block| block.cast::<u8>().as_ptr())
            }
            None => System.realloc(block, full_layout, new_full_layout.size()),
        };
        if new_block.is_null() {
            new_block
        } else {
            new_block.add(offset)
        }
    }
}

/// Returns the index of the class of an allocation, or `None` if the allocation must never be cached.
///
/// The classes are the multiples of 16 up to 128, then four classes between each power of two and the
/// next one.
#[inline]
fn size_class(layout: Layout) -> Option<usize> {
    if layout.align() > 16 || layout.size() > 1024 * 1024 {
        return None;
    }
    let last_byte = layout.size().saturating_sub(1);
    if last_byte < 128 {
        return Some(last_byte / 16);
    }
    // At least 7.
    let log2 = usize::try_from(last_byte.ilog2()).unwrap_or_else(|_| unreachable!());
    Some(8 + (log2 - 7) * 4 + ((last_byte >> (log2 - 2)) & 3))
}

/// Returns the layout of all the allocations of the given class.
///
/// As the thread that frees a block isn't necessarily the one that has allocated it, all the
/// allocations must use this layout, even when the cache is disabled.
#[inline]
fn class_layout(class: usize) -> Layout {
    let size = match class.checked_sub(8) {
        None => (class + 1) * 16,
        Some(index) => (5 + index % 4) << (5 + index / 4),
    };
    Layout::from_size_align(size, 16).unwrap_or_else(|_| unreachable!())
}

// SAFETY: the blocks come from an allocator, are at least as large and as aligned as requested, and are
// in a list of free blocks only between the moment when they are freed and the moment when they are
// allocated again.
unsafe impl GlobalAlloc for CachedAlloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let Some(class) = size_class(layout) else {
            return alloc_block(
                FREE_BLOCKS.with(|blocks| blocks.source.get()),
                layout,
                false,
            );
        };
        FREE_BLOCKS.with(|blocks| {
            // The list is empty if the cache is disabled.
            let (block, num_blocks) = blocks.lists[class].get();
            if block.is_null() {
                return alloc_block(blocks.source.get(), class_layout(class), false);
            }
            // SAFETY: the blocks of the list start with a pointer to the next one.
            let next = unsafe { block.cast::<*mut u8>().read() };
            blocks.lists[class].set((next, num_blocks - 1));
            block
        })
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let Some(class) = size_class(layout) else {
            // SAFETY: the requirements are the same.
            unsafe { dealloc_block(ptr, layout) };
            return;
        };
        FREE_BLOCKS.with(|blocks| {
            let (next, num_blocks) = blocks.lists[class].get();
            let layout = class_layout(class);
            // Limit the amount of memory that isn't available to the other threads.
            let max_blocks = (512 * 1024 / layout.size()).max(2);
            if !blocks.enabled.get() || num_blocks >= max_blocks {
                // SAFETY: `alloc` has allocated this block with this layout.
                unsafe { dealloc_block(ptr, layout) };
                return;
            }
            // SAFETY: the block is at least 16 bytes long, is aligned to 16 bytes, and is no
            // longer used.
            unsafe { ptr.cast::<*mut u8>().write(next) };
            blocks.lists[class].set((ptr, num_blocks + 1));
        });
    }

    #[inline]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if size_class(layout).is_none() {
            // Large allocations are often already filled with zeroes by the kernel.
            return alloc_block(FREE_BLOCKS.with(|blocks| blocks.source.get()), layout, true);
        }
        // SAFETY: the requirements are the same.
        let ptr = unsafe { self.alloc(layout) };
        if !ptr.is_null() {
            // SAFETY: the block has just been allocated with at least this size.
            unsafe { ptr.write_bytes(0, layout.size()) };
        }
        ptr
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the caller guarantees that the new size is valid.
        let new_layout = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
        match (size_class(layout), size_class(new_layout)) {
            // SAFETY: the requirements are the same.
            (None, None) => return unsafe { realloc_block(ptr, layout, new_layout) },
            (Some(old), Some(new)) if old == new => return ptr,
            _ => {}
        }
        // SAFETY: the layouts are valid, the two blocks don't overlap, and are both at least as
        // large as what is copied.
        unsafe {
            let new_ptr = self.alloc(new_layout);
            if !new_ptr.is_null() {
                new_ptr.copy_from_nonoverlapping(ptr, layout.size().min(new_size));
                self.dealloc(ptr, layout);
            }
            new_ptr
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{CachedAlloc, ThreadCache, class_layout, size_class};
    use alloc::vec::Vec;
    use core::{
        alloc::{AllocError, Allocator, GlobalAlloc as _, Layout},
        ptr::NonNull,
        sync::atomic::{AtomicUsize, Ordering},
    };
    use std::alloc::System;

    /// Performs random allocations on multiple threads, whose cache is sometimes enabled, and that
    /// free the allocations of each other, and checks that the content of the allocations isn't
    /// modified.
    #[test]
    fn fuzz() {
        /// Allocation filled with bytes equal to `fill`.
        struct Block {
            ptr: *mut u8,
            layout: Layout,
            fill: u8,
        }
        // SAFETY: the allocator supports freeing the allocations of the other threads.
        unsafe impl Send for Block {}

        for size in 0..=1024 * 1024usize {
            let layout = Layout::from_size_align(size, 1).unwrap_or_else(|_| panic!());
            let Some(class) = size_class(layout) else {
                panic!()
            };
            assert!(class_layout(class).size() >= size);
            assert!(class == 0 || class_layout(class - 1).size() < size);
        }

        /// Where the memory comes from while the cache is enabled. Contains the number of bytes
        /// allocated in total, and the number of bytes that haven't been freed.
        struct Source(AtomicUsize, AtomicUsize);
        // SAFETY: everything is forwarded to `System`.
        unsafe impl Allocator for Source {
            fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
                self.0.fetch_add(layout.size(), Ordering::Relaxed);
                self.1.fetch_add(layout.size(), Ordering::Relaxed);
                System.allocate(layout)
            }
            unsafe fn deallocate(&self, ptr: NonNull<u8>, layout: Layout) {
                self.1.fetch_sub(layout.size(), Ordering::Relaxed);
                // SAFETY: the requirements are the same.
                unsafe { System.deallocate(ptr, layout) }
            }
        }
        static SOURCE: Source = Source(AtomicUsize::new(0), AtomicUsize::new(0));

        let shared = std::sync::Mutex::new(Vec::<Block>::new());
        std::thread::scope(|scope| {
            for seed in 1..5u64 {
                let shared = &shared;
                scope.spawn(move || {
                    // State of the xorshift random number generator.
                    let mut rng = seed * 0x2545_f491_4f6c_dd1d;
                    let mut cache = None;
                    for _ in 0..20000 {
                        rng ^= rng << 13;
                        rng ^= rng >> 7;
                        rng ^= rng << 17;
                        let random = rng.to_le_bytes();
                        if random[0] == 0 {
                            cache = match cache {
                                Some(_) => None,
                                None => Some(ThreadCache::enable(&SOURCE)),
                            };
                        } else if let (1, Some(cache)) = (random[0], &cache) {
                            cache.clear();
                        }

                        // Up to 2 MiB.
                        let size = (usize::from(u16::from_le_bytes([random[1], random[2]])) << 5)
                            >> (random[3] % 20);
                        let align = 1usize << (random[4] % 7);
                        let layout =
                            Layout::from_size_align(size + 1, align).unwrap_or_else(|_| panic!());
                        let block = {
                            let mut shared = shared.lock().unwrap_or_else(|_| panic!());
                            let index = usize::from(random[5]) % (shared.len() + 1);
                            (index < shared.len()).then(|| shared.swap_remove(index))
                        };
                        let new_block = match block {
                            Some(block) => {
                                // SAFETY: the block is valid, has been entirely initialized, and
                                // isn't used after having been freed or reallocated.
                                unsafe {
                                    let content =
                                        core::slice::from_raw_parts(block.ptr, block.layout.size());
                                    assert!(content.iter().all(|byte| *byte == block.fill));
                                    if random[6] < 128 {
                                        CachedAlloc.dealloc(block.ptr, block.layout);
                                        continue;
                                    }
                                    let ptr =
                                        CachedAlloc.realloc(block.ptr, block.layout, size + 1);
                                    assert!(!ptr.is_null());
                                    let preserved = block.layout.size().min(size + 1);
                                    let content = core::slice::from_raw_parts(ptr, preserved);
                                    assert!(content.iter().all(|byte| *byte == block.fill));
                                    Block {
                                        ptr,
                                        layout: Layout::from_size_align(
                                            size + 1,
                                            block.layout.align(),
                                        )
                                        .unwrap_or_else(|_| panic!()),
                                        fill: random[7],
                                    }
                                }
                            }
                            None => {
                                // SAFETY: the size isn't zero.
                                let ptr = unsafe {
                                    if random[6] < 128 {
                                        CachedAlloc.alloc(layout)
                                    } else {
                                        CachedAlloc.alloc_zeroed(layout)
                                    }
                                };
                                assert!(!ptr.is_null());
                                if random[6] >= 128 {
                                    // SAFETY: the block has been initialized with zeroes.
                                    let content =
                                        unsafe { core::slice::from_raw_parts(ptr, layout.size()) };
                                    assert!(content.iter().all(|byte| *byte == 0));
                                }
                                Block {
                                    ptr,
                                    layout,
                                    fill: random[7],
                                }
                            }
                        };
                        assert!(
                            new_block
                                .ptr
                                .addr()
                                .is_multiple_of(new_block.layout.align())
                        );
                        // SAFETY: the block is valid and has at least this size.
                        unsafe {
                            new_block
                                .ptr
                                .write_bytes(new_block.fill, new_block.layout.size());
                        }
                        shared.lock().unwrap_or_else(|_| panic!()).push(new_block);
                    }
                    drop(cache);
                });
            }
        });
        for block in shared.into_inner().unwrap_or_else(|_| panic!()) {
            // SAFETY: the block is valid and is no longer used.
            unsafe { CachedAlloc.dealloc(block.ptr, block.layout) };
        }
        assert_ne!(SOURCE.0.load(Ordering::Relaxed), 0);
        assert_eq!(SOURCE.1.load(Ordering::Relaxed), 0);
    }
}
