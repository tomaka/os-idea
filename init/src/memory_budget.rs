//! Measures and limits the memory used by the programs and by their compilation.
//!
//! When the machine runs out of memory, the kernel can only panic, as there isn't any process that
//! it could kill other than this one. The limits make sure that it never comes to that.

use core::fmt;
use std::sync::{Condvar, Mutex, PoisonError};

/// Memory that the programs and their compilation can use, and how much is being used.
pub struct MemoryBudget {
    /// Maximum value of [`Usage::programs`].
    max_programs: usize,
    /// Maximum value of [`Usage::compilation`], unless a single function is being compiled.
    max_compilation: usize,
    usage: Mutex<Usage>,
    /// Notified when [`Usage::compilation`] decreases.
    compilation_finished: Condvar,
}

/// See [`MemoryBudget::usage`].
struct Usage {
    /// Number of bytes allocated for the programs: compiled code, stacks, and linear memories.
    programs: usize,
    /// Number of bytes reserved by the [`CompilationReservation`]s that are alive.
    compilation: usize,
    /// Number of [`CompilationReservation`]s that are alive.
    num_compilations: usize,
}

/// Error returned when the programs would use too much memory.
#[derive(Debug)]
pub struct LimitReached;

/// Memory reserved in order to compile a function. Destroying it gives the memory back.
pub struct CompilationReservation<'a> {
    budget: &'a MemoryBudget,
    size: usize,
}

impl MemoryBudget {
    /// Splits the given number of bytes, which is the total memory of the machine.
    ///
    /// A quarter is for the compilation. Another quarter, but at most 256 MiB, is for everything
    /// that isn't measured, such as the kernel and the rest of `init`. The programs can use the
    /// rest.
    #[inline]
    pub fn new(total_memory: usize) -> Self {
        MemoryBudget {
            max_programs: total_memory
                - total_memory / 4
                - (total_memory / 4).min(256 * 1024 * 1024),
            max_compilation: total_memory / 4,
            usage: Mutex::new(Usage {
                programs: 0,
                compilation: 0,
                num_compilations: 0,
            }),
            compilation_finished: Condvar::new(),
        }
    }

    /// Must be called before allocating memory for a program.
    pub fn add_program_memory(&self, size: usize) -> Result<(), LimitReached> {
        let mut usage = self.usage.lock().unwrap_or_else(PoisonError::into_inner);
        usage.programs = usage
            .programs
            .checked_add(size)
            .filter(|programs| *programs <= self.max_programs)
            .ok_or(LimitReached)?;
        Ok(())
    }

    /// Must be called after freeing memory passed to [`MemoryBudget::add_program_memory`].
    #[inline]
    pub fn remove_program_memory(&self, size: usize) {
        let mut usage = self.usage.lock().unwrap_or_else(PoisonError::into_inner);
        usage.programs -= size;
    }

    /// Reserves the memory necessary to compile a function whose Wasm code has the given size.
    /// Blocks the current thread until enough memory is available.
    ///
    /// A function that would need more than the maximum is compiled anyway, but only when no other
    /// function is.
    pub fn reserve_compilation(&self, function_size: usize) -> CompilationReservation<'_> {
        // TODO: this is an estimate, as Cranelift only supports the global allocator; functions of
        // Rust programs have been measured to need at most 930 bytes per byte of Wasm code
        let size = function_size.saturating_mul(1024);
        let mut usage = self
            .compilation_finished
            .wait_while(
                self.usage.lock().unwrap_or_else(PoisonError::into_inner),
                |usage| {
                    usage.num_compilations != 0
                        && usage.compilation.saturating_add(size) > self.max_compilation
                },
            )
            .unwrap_or_else(PoisonError::into_inner);
        // Can't overflow, as `compilation` is 0 if `size` is above the maximum.
        usage.compilation += size;
        usage.num_compilations += 1;
        CompilationReservation { budget: self, size }
    }
}

impl fmt::Debug for MemoryBudget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryBudget").finish()
    }
}

impl Drop for CompilationReservation<'_> {
    fn drop(&mut self) {
        let mut usage = self
            .budget
            .usage
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        usage.compilation -= self.size;
        usage.num_compilations -= 1;
        drop(usage);
        self.budget.compilation_finished.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::MemoryBudget;
    use crate::alloc_mmap::Mmap;
    use alloc::{sync::Arc, vec::Vec};
    use core::alloc::{Allocator as _, Layout};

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
                        let _reservation = budget.reserve_compilation(size);
                        let usage = budget.usage.lock().unwrap_or_else(|_| panic!());
                        assert!(usage.compilation <= TOTAL / 4 || usage.num_compilations == 1);
                    }
                });
            }

            let allocator = Mmap::read_write(Arc::clone(&budget));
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
                let usage = budget.usage.lock().unwrap_or_else(|_| panic!());
                assert_eq!(usage.programs, allocated);
                assert!(allocated <= TOTAL / 2);
            }
            assert_ne!(num_failures, 0);
            for (ptr, size) in blocks {
                // SAFETY: the blocks have been allocated with this layout and are still valid.
                unsafe { allocator.deallocate(ptr, layout(size)) };
            }
        });
        let usage = budget.usage.lock().unwrap_or_else(|_| panic!());
        assert_eq!(
            (usage.programs, usage.compilation, usage.num_compilations),
            (0, 0, 0)
        );
    }
}
