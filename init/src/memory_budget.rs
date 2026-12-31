//! Measures and limits the memory used by the programs and by their compilation.
//!
//! When the machine runs out of memory, the kernel can only panic, as there isn't any process that
//! it could kill other than this one. The limits make sure that it never comes to that.
//!
//! The memory is measured by wrapping the allocators in a [`Limited`].

use alloc::sync::Arc;
use core::{
    alloc::{AllocError, Allocator, Layout},
    fmt,
    ptr::NonNull,
    sync::atomic::{AtomicUsize, Ordering},
};
use std::sync::{Condvar, Mutex, PoisonError};

/// Memory that the programs and their compilation can use, and how much is being used.
pub struct MemoryBudget {
    /// Compiled code, stacks, and linear memories of the programs.
    programs: Account,
    /// Memory used by the compilation. Never refuses an allocation, as Cranelift can't handle it.
    compilation: Account,
    /// Maximum amount of memory for the compilation, unless a single function is being compiled.
    max_compilation: usize,
    /// Functions being compiled.
    reservations: Mutex<Reservations>,
    /// Notified when a [`CompilationReservation`] is destroyed.
    reservation_finished: Condvar,
}

/// Number of bytes allocated through all the [`Limited`]s that share this object.
struct Account {
    used: AtomicUsize,
    /// Maximum value of `used`.
    max: usize,
}

/// See [`MemoryBudget::reservations`].
struct Reservations {
    /// Sum of [`CompilationReservation::size`].
    size: usize,
    /// Number of [`CompilationReservation`]s that are alive.
    count: usize,
}

/// Wraps around an implementation of [`Allocator`], in order to count the allocated memory in a
/// [`MemoryBudget`] and to refuse the allocations that exceed it.
#[derive(Clone)]
pub struct Limited<A> {
    inner: A,
    /// Where the allocations are counted, or `None` if they aren't.
    budget: Option<(Arc<MemoryBudget>, MemoryUser)>,
}

/// See [`Limited::budget`].
#[derive(Clone, Copy)]
enum MemoryUser {
    Programs,
    Compilation,
}

/// Permission to compile a function. Must be destroyed once the function has been compiled.
pub struct CompilationReservation<'a> {
    budget: &'a MemoryBudget,
    /// Number of bytes that compiling the function is expected to use.
    size: usize,
}

impl MemoryBudget {
    /// Splits the given number of bytes, which is the total memory of the machine.
    ///
    /// A quarter is for the compilation. Another quarter, but at most 256 MiB, is for everything
    /// that isn't measured, such as the kernel and the rest of `init`. The programs can use the
    /// rest.
    pub fn new(total_memory: usize) -> Self {
        MemoryBudget {
            programs: Account {
                used: AtomicUsize::new(0),
                max: total_memory - total_memory / 4 - (total_memory / 4).min(256 * 1024 * 1024),
            },
            compilation: Account {
                used: AtomicUsize::new(0),
                max: usize::MAX,
            },
            max_compilation: total_memory / 4,
            reservations: Mutex::new(Reservations { size: 0, count: 0 }),
            reservation_finished: Condvar::new(),
        }
    }

    /// Must be called before compiling a function whose Wasm code has the given size. If there isn't
    /// enough memory for the compilation, calls `before_wait` then blocks the current thread until
    /// other functions have been compiled.
    ///
    /// A function that needs more than the maximum is compiled anyway, but only when no other
    /// function is.
    pub fn reserve_compilation(
        &self,
        function_size: usize,
        before_wait: impl FnOnce(),
    ) -> CompilationReservation<'_> {
        // How much memory is going to be used can't be known in advance. Functions of Rust programs
        // have been measured to need at most 930 bytes per byte of Wasm code. If this isn't enough,
        // the measured memory prevents other functions from starting.
        let size = function_size.saturating_mul(1024);
        let mut reservations = self
            .reservations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if self.must_wait(&reservations, size) {
            drop(reservations);
            before_wait();
            reservations = self
                .reservation_finished
                .wait_while(
                    self.reservations
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner),
                    |reservations| self.must_wait(reservations, size),
                )
                .unwrap_or_else(PoisonError::into_inner);
        }
        // Can't overflow, as the previous value is 0 if `size` is above the maximum.
        reservations.size += size;
        reservations.count += 1;
        CompilationReservation { budget: self, size }
    }

    /// Returns `true` if there isn't enough memory at the moment for compiling a function that is
    /// expected to use the given number of bytes.
    fn must_wait(&self, reservations: &Reservations, size: usize) -> bool {
        // The functions that have just started haven't allocated everything yet.
        let used = reservations
            .size
            .max(self.compilation.used.load(Ordering::Relaxed));
        reservations.count != 0 && used.saturating_add(size) > self.max_compilation
    }
}

impl fmt::Debug for MemoryBudget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryBudget").finish()
    }
}

impl Drop for CompilationReservation<'_> {
    fn drop(&mut self) {
        let mut reservations = self
            .budget
            .reservations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        reservations.size -= self.size;
        reservations.count -= 1;
        drop(reservations);
        self.budget.reservation_finished.notify_all();
    }
}

impl<A> Limited<A> {
    /// Wraps around an allocator used for the memory of the programs. Allocating fails if the
    /// programs would use more memory than allowed.
    #[inline]
    pub fn programs(inner: A, budget: Arc<MemoryBudget>) -> Self {
        Limited {
            inner,
            budget: Some((budget, MemoryUser::Programs)),
        }
    }

    /// Wraps around an allocator used for compiling programs. The memory is only measured, and
    /// [`MemoryBudget::reserve_compilation`] must be used in order to enforce the limit.
    #[inline]
    pub fn compilation(inner: A, budget: Arc<MemoryBudget>) -> Self {
        Limited {
            inner,
            budget: Some((budget, MemoryUser::Compilation)),
        }
    }

    /// Wraps around an allocator without counting its allocations.
    #[inline]
    pub fn not_counted(inner: A) -> Self {
        Limited {
            inner,
            budget: None,
        }
    }

    /// Returns where the allocations are counted.
    fn account(&self) -> Option<&Account> {
        match &self.budget {
            Some((budget, MemoryUser::Programs)) => Some(&budget.programs),
            Some((budget, MemoryUser::Compilation)) => Some(&budget.compilation),
            None => None,
        }
    }

    /// Counts memory that is about to be allocated.
    fn add(&self, size: usize) -> Result<(), AllocError> {
        let Some(account) = self.account() else {
            return Ok(());
        };
        account
            .used
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                used.checked_add(size).filter(|used| *used <= account.max)
            })
            .map(|_| ())
            .map_err(|_| AllocError)
    }

    /// Stops counting memory that has been freed, or that couldn't be allocated.
    fn remove(&self, size: usize) {
        if let Some(account) = self.account() {
            account.used.fetch_sub(size, Ordering::Relaxed);
        }
    }
}

// SAFETY: everything is forwarded to the inner allocator.
unsafe impl<A: Allocator> Allocator for Limited<A> {
    fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
        self.add(layout.size())?;
        self.inner
            .allocate(layout)
            .inspect_err(|_| self.remove(layout.size()))
    }

    fn allocate_zeroed(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
        self.add(layout.size())?;
        self.inner
            .allocate_zeroed(layout)
            .inspect_err(|_| self.remove(layout.size()))
    }

    unsafe fn deallocate(&self, ptr: NonNull<u8>, layout: Layout) {
        // SAFETY: the requirements are the same.
        unsafe { self.inner.deallocate(ptr, layout) };
        self.remove(layout.size());
    }

    unsafe fn grow(
        &self,
        ptr: NonNull<u8>,
        old_layout: Layout,
        new_layout: Layout,
    ) -> Result<NonNull<[u8]>, AllocError> {
        // Can't underflow, as the caller guarantees that the new size isn't smaller.
        let added = new_layout.size() - old_layout.size();
        self.add(added)?;
        // SAFETY: the requirements are the same.
        unsafe { self.inner.grow(ptr, old_layout, new_layout) }.inspect_err(|_| self.remove(added))
    }

    unsafe fn grow_zeroed(
        &self,
        ptr: NonNull<u8>,
        old_layout: Layout,
        new_layout: Layout,
    ) -> Result<NonNull<[u8]>, AllocError> {
        // Can't underflow, as the caller guarantees that the new size isn't smaller.
        let added = new_layout.size() - old_layout.size();
        self.add(added)?;
        // SAFETY: the requirements are the same.
        unsafe { self.inner.grow_zeroed(ptr, old_layout, new_layout) }
            .inspect_err(|_| self.remove(added))
    }

    unsafe fn shrink(
        &self,
        ptr: NonNull<u8>,
        old_layout: Layout,
        new_layout: Layout,
    ) -> Result<NonNull<[u8]>, AllocError> {
        // SAFETY: the requirements are the same.
        let result = unsafe { self.inner.shrink(ptr, old_layout, new_layout) }?;
        // Can't underflow, as the caller guarantees that the new size isn't larger.
        self.remove(old_layout.size() - new_layout.size());
        Ok(result)
    }
}

impl<A> fmt::Debug for Limited<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Limited").finish()
    }
}

#[cfg(test)]
mod tests {
    use super::{Limited, MemoryBudget};
    use crate::alloc_mmap::Mmap;
    use alloc::{sync::Arc, vec::Vec};
    use core::{
        alloc::{Allocator as _, Layout},
        sync::atomic::Ordering,
    };

    /// Allocates, grows, shrinks, and frees memory at random while other threads reserve memory for
    /// the compilation, and checks that the limits are respected and that the content is preserved.
    #[test]
    fn fuzz() {
        const TOTAL: usize = 64 * 1024 * 1024;
        let budget = Arc::new(MemoryBudget::new(TOTAL));
        std::thread::scope(|scope| {
            for seed in 1..5u64 {
                let budget = &budget;
                scope.spawn(move || {
                    // State of the xorshift random number generator.
                    let mut rng = seed * 0x2545_f491_4f6c_dd1d;
                    for _ in 0..5000 {
                        rng ^= rng << 13;
                        rng ^= rng >> 7;
                        rng ^= rng << 17;
                        // Up to twice the maximum.
                        let size = usize::try_from(rng % 32768).unwrap_or_else(|_| panic!());
                        let _reservation = budget.reserve_compilation(size, || {});
                        let reservations = budget.reservations.lock().unwrap_or_else(|_| panic!());
                        assert!(reservations.size <= TOTAL / 4 || reservations.count == 1);
                    }
                });
            }

            let allocator = Limited::programs(Mmap::read_write(), Arc::clone(&budget));
            let layout = |size| Layout::from_size_align(size, 16).unwrap_or_else(|_| panic!());
            let mut blocks = Vec::new();
            let mut allocated = 0;
            let mut num_failures = 0;
            let mut rng = 0x9e37_79b9_7f4a_7c15u64;
            for _ in 0..5000 {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                let size =
                    usize::try_from((rng >> 8) % (4 * 1024 * 1024)).unwrap_or_else(|_| panic!());
                let index =
                    usize::try_from(rng >> 40).unwrap_or_else(|_| panic!()) % (blocks.len() + 1);
                let old = (index < blocks.len()).then(|| blocks.swap_remove(index));
                let old_size = old.map_or(0, |(_, size)| size);
                // SAFETY: the blocks have been allocated with this layout and are still valid.
                let result = unsafe {
                    match old {
                        None => allocator.allocate_zeroed(layout(size)),
                        Some((ptr, old_size)) if rng % 16 == 0 => {
                            allocator.deallocate(ptr, layout(old_size));
                            allocated -= old_size;
                            continue;
                        }
                        Some((ptr, old_size)) if size >= old_size => {
                            allocator.grow_zeroed(ptr, layout(old_size), layout(size))
                        }
                        Some((ptr, old_size)) => {
                            allocator.shrink(ptr, layout(old_size), layout(size))
                        }
                    }
                };
                match result {
                    Ok(ptr) => {
                        allocated = allocated - old_size + size;
                        let ptr = ptr.cast::<u8>();
                        if size != 0 {
                            // SAFETY: the block has this size and is initialized.
                            unsafe {
                                assert_eq!(ptr.read(), u8::from(old_size != 0));
                                ptr.write(1);
                            }
                        }
                        blocks.push((ptr, size));
                    }
                    Err(_) => {
                        assert!(allocated - old_size + size > TOTAL / 2);
                        num_failures += 1;
                        blocks.extend(old);
                    }
                }
                assert_eq!(budget.programs.used.load(Ordering::Relaxed), allocated);
                assert!(allocated <= TOTAL / 2);
            }
            assert_ne!(num_failures, 0);
            for (ptr, size) in blocks {
                // SAFETY: the blocks have been allocated with this layout and are still valid.
                unsafe { allocator.deallocate(ptr, layout(size)) };
            }
        });
        let reservations = budget.reservations.lock().unwrap_or_else(|_| panic!());
        assert_eq!((reservations.size, reservations.count), (0, 0));
        assert_eq!(budget.programs.used.load(Ordering::Relaxed), 0);
    }
}
