//! Mechanisms that make the threads of `init` sleep while the executor has nothing for them to do.
//!
//! The programs are run by one thread of `init` per CPU core, which sleep thanks to a
//! [`ThreadsWaker`]. Everything else is done by the main thread, which sleeps in `ppoll` and is woken
//! up by an [`EventsWaker`].

use core::sync::atomic::{AtomicBool, Ordering};
use std::{
    os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd},
    sync::{Condvar, Mutex, PoisonError},
};

/// Wakes up the threads that run the programs. Must be passed to
/// [`executor::ExecutorBuilder::set_threads_waker`].
pub struct ThreadsWaker {
    /// Total number of times that the waker has been woken up.
    num_wake_ups: Mutex<u64>,
    /// Notified once every time `num_wake_ups` is increased.
    condvar: Condvar,
}

impl ThreadsWaker {
    /// Initializes a new [`ThreadsWaker`].
    #[inline]
    pub fn new() -> Self {
        ThreadsWaker {
            num_wake_ups: Mutex::new(0),
            condvar: Condvar::new(),
        }
    }

    /// Runs the programs of the given executor forever. Must be called once per CPU core.
    ///
    /// The executor must have been built with this waker.
    pub fn run_programs(
        &self,
        executor: &executor::Executor<
            crate::memory_budget::Limited<crate::alloc_mmap::Mmap>,
            crate::memory_budget::Limited<crate::alloc_mmap::Mmap>,
            crate::memory_budget::Limited<crate::alloc_mmap::Mmap>,
        >,
    ) -> ! {
        loop {
            // Loaded before checking that nothing is ready, so that a program that becomes ready
            // right after the check isn't missed.
            let num_wake_ups = *self
                .num_wake_ups
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if executor.run_thread() {
                while executor.run_thread() {}
                continue;
            }
            // Only the wait matters, not the value that the guard gives access to.
            drop(
                self.condvar
                    .wait_while(
                        self.num_wake_ups
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner),
                        |current| *current == num_wake_ups,
                    )
                    .unwrap_or_else(PoisonError::into_inner),
            );
        }
    }
}

impl alloc::task::Wake for ThreadsWaker {
    fn wake(self: alloc::sync::Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &alloc::sync::Arc<Self>) {
        *self
            .num_wake_ups
            .lock()
            .unwrap_or_else(PoisonError::into_inner) += 1;
        self.condvar.notify_one();
    }
}

/// Wakes up the main thread. Must be passed to [`executor::ExecutorBuilder::set_events_waker`].
pub struct EventsWaker {
    /// `eventfd` that is readable if and only if the waker has been woken up since the last call to
    /// [`EventsWaker::reset`].
    event_fd: OwnedFd,
    /// `true` if `event_fd` has been written to since the last call to [`EventsWaker::reset`].
    /// Avoids a system call for each event if the main thread is already awake.
    is_awake: AtomicBool,
}

impl EventsWaker {
    /// Initializes a new [`EventsWaker`].
    pub fn new() -> Result<Self, syscalls::Errno> {
        // SAFETY: `eventfd2` doesn't access the memory of this program.
        let event_fd = unsafe {
            // EFD_CLOEXEC | EFD_NONBLOCK
            syscalls::syscall!(syscalls::Sysno::eventfd2, 0usize, 0o2004000usize)
        }?;
        Ok(EventsWaker {
            // SAFETY: the kernel has just returned this file descriptor, and nothing else owns it.
            event_fd: unsafe {
                OwnedFd::from_raw_fd(i32::try_from(event_fd).unwrap_or_else(|_| unreachable!()))
            },
            is_awake: AtomicBool::new(false),
        })
    }

    /// File descriptor that becomes readable when the waker is woken up.
    #[inline]
    pub fn fd(&self) -> i32 {
        self.event_fd.as_raw_fd()
    }

    /// Must be called after the file descriptor has become readable, before handling the events of
    /// the executor.
    pub fn reset(&self) {
        let mut value = 0u64;
        // SAFETY: the buffer is valid and has the size that `eventfd` requires.
        if let Err(err) = unsafe {
            syscalls::syscall!(
                syscalls::Sysno::read,
                self.event_fd.as_raw_fd(),
                &raw mut value,
                size_of::<u64>()
            )
        } && err != syscalls::Errno::EINTR
            && err != syscalls::Errno::EAGAIN
        {
            println!("Failed to read an eventfd: {err}");
        }
        // Done after reading. If the waker is woken up between the two, nothing is written, but
        // the event has already been pushed and is handled after this function returns.
        self.is_awake.swap(false, Ordering::AcqRel);
    }
}

impl alloc::task::Wake for EventsWaker {
    fn wake(self: alloc::sync::Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &alloc::sync::Arc<Self>) {
        if self.is_awake.swap(true, Ordering::AcqRel) {
            return;
        }
        let value = 1u64;
        // SAFETY: the buffer is valid and has the size that `eventfd` requires.
        if let Err(err) = unsafe {
            syscalls::syscall!(
                syscalls::Sysno::write,
                self.event_fd.as_raw_fd(),
                &raw const value,
                size_of::<u64>()
            )
        } {
            println!("Failed to write to an eventfd: {err}");
        }
    }
}
