// Copyright 2026  Pierre Krieger

//! Adds to a Wasm program a scheduler that runs any number of threads on a fixed number of CPU cores.
//!
//! See [`add_scheduler`].
//!
//! In this module, a *thread* is a thread created by the program, and a *core* is a thread started by
//! Redshirt.
//!
//! # Switching between threads
//!
//! Wasm code can't access its own call stack. In order to suspend a thread, all the functions that it
//! is executing must consequently return after having saved their state, which is called unwinding. In
//! order to resume it, these functions are called again and restore their state, which is called
//! rewinding. This is the same principle as the Asyncify pass of Binaryen.
//!
//! This requires modifying the functions that can be in the middle of being executed when a thread is
//! suspended, meaning the ones that execute an instruction or call an import that makes the thread
//! wait, and the ones that directly or indirectly call them. Calls through a table are considered as
//! calling all the functions that have the correct signature and that are in an element segment. The
//! other functions aren't modified.
//!
//! The global `$state` of the scheduler is 0 during the normal execution, 1 while unwinding, and 2 while
//! rewinding. The global `$save` is the address after the last saved function. The function that is
//! suspended first is saved first, and thus restored last.
//!
//! In each modified function, the calls that might suspend the thread are numbered starting from 1, and
//! are called *sites*. A local variable named *resume point* below contains the number of the site
//! that must be reached if the function is rewinding, and 0 otherwise. A function has this shape:
//!
//! ```text
//! block $unwind
//!   if $state != 0
//!     restore all the local variables, including the resume point
//!   end
//!   (body)
//!   return
//! end
//! save all the local variables, including the resume point
//! return dummy values
//! ```
//!
//! Wasm can't jump in the middle of a block. Instead, everything between the start of a block and the
//! code to reach is skipped, and that code is either a site or a nested block that contains a site.
//! These are called *items* below. A block that contains two items has this shape:
//!
//! ```text
//! block
//!   block
//!     block
//!       jump to the correct item if the resume point isn't 0
//!       (code before the first item)
//!     end
//!     (first item)
//!     (code between the first and the second item)
//!   end
//!   (second item)
//!   (code after the second item)
//! end
//! ```
//!
//! As the operand stack can't be saved, all its values are moved to local variables before each item.
//! The condition of an `if` is one of these values, and the same branch is thus taken when rewinding. It
//! has its own local variable, as the ones of the other values can be overwritten by the content of the
//! block, which uses the same height of the operand stack.
//!
//! A `try_table` is a block like any other. Exceptions are only thrown during the normal execution, and
//! thus never interfere with the unwinding and rewinding. References to exceptions can't be written in
//! memory. Saving one consists in throwing the exception and catching it in order to obtain its tag and
//! its values, and restoring it consists in throwing an identical exception and catching it.
//!
//! A site sets the resume point to 0, does the call, and, if `$state` isn't 0 afterwards, sets the resume
//! point to its own number and jumps to `$unwind`.

use alloc::{vec, vec::Vec};
use core::convert::Infallible;
use wasm_encoder::{
    Encode as _,
    reencode::{self, Reencode},
};

use crate::{Error, interface_module_name, mem_arg, parse_name_subsection, timer_interface};

/// Modifies a Wasm module that uses the `wasi-threads` proposal, so that its threads are executed by the
/// cores that Redshirt starts. A function named `main` is added.
///
/// The module must be valid, must define a single memory, which must be shared and 32-bit, must
/// export functions named `_start` and `wasi_thread_start` with the signatures mandated by WASI,
/// and must not export anything named `main`.
///
/// The module can import the following functions from the Wasm module named `redshirt-threads`:
///
/// - `spawn`, which behaves the same as `wasi.thread-spawn`.
/// - `yield`, which behaves the same as `sched_yield`.
/// - `scratch`, which takes no parameter, and returns the address of a buffer of 128 kiB, aligned on
///   65536 bytes, that no other thread uses.
///
/// Returns an error if a function that must be modified contains instructions that aren't supported.
pub(crate) fn add_scheduler(wasm: &[u8]) -> Result<Vec<u8>, Error> {
    // The memory reserved by the scheduler starts at `$base`, which is after the initial memory of
    // the program:
    //
    // - One page containing the fields below and initially filled with zeroes.
    // - The thread structure of the main thread.
    //
    // Fields, by offset. All of them except for 0 and 4 must only be accessed while the lock is held.
    //
    // -  0: lock. 0 if unlocked, 1 if locked, 2 if locked and some cores might be waiting for it.
    // -  4: number of sleeping cores that must wake up. Sleeping cores wait on it.
    // -  8: number of sleeping cores, not counting the ones that have been told to wake up.
    // - 12: 1 if a core is receiving a message.
    // - 16: 1 if a wake-up message, which is a message that the timer interface sends immediately, has
    //       been requested and not received yet.
    // - 20: number of threads waiting for a message or a timeout.
    // - 24: identifier of the last thread that has been created.
    // - 28: list of all the thread structures that aren't the one of the main thread, linked
    //       through their field 8.
    // - 32: list of the thread structures that can be reused, linked through their field 0.
    // - 40: list of the threads that are ready to run.
    // - 48: list of the threads waiting for `memory.atomic.notify`.
    // - 56: list of the threads waiting for a message.
    // - 64: list of the messages that no thread was waiting for.
    // - 128: for each power of two, list of the free buffers of that size, linked through their field 0.
    // - 256: request for a wake-up message.
    //
    // The lists at offsets 40 to 64 are doubly-linked, and contain the address of the first element
    // then of the last element. Their elements start with the address of the next then of the
    // previous elements.
    //
    // Thread structure, 19 pages:
    //
    // -  0: next element of the list. 4: previous element of the list. 8: see above.
    // - 12: 1 if the start function of the module has been executed.
    // - 16: identifier of the thread. 20: value passed to `spawn`.
    // - 24: value to return once the thread is resumed.
    // - 28: address passed to `memory.atomic.wait`.
    // - 32: number between 1 and 65535, incremented at each `memory.atomic.wait`, that makes it possible
    //       to ignore the timeouts of the previous ones.
    // - 36: 1 if waiting for a `memory.atomic.wait` with a timeout.
    // - 40: 1 if the thread is unwinding, in which case it can't be run yet.
    // - 44: 1 if the thread must be run once it has finished unwinding.
    // - 48: value of `$save` when the thread has finished unwinding.
    // - 52: 1 if the thread has already been run.
    // - 56: messages that the thread waits for: 0 for any, 1 for a response, 2 for an interface.
    // - 60: identifier of the request, if waiting for a response.
    // - 64: 32 bytes of the interface, if waiting for the messages of an interface.
    // - 96: request sent to the timer interface.
    // - 112: buffer where to write the message. 116: size of this buffer.
    // - 128: values of the globals.
    // - 65536: buffer returned by `scratch`.
    // - 196608: saved functions.
    //
    // Message buffer:
    //
    // -  0: next element of the list. 4: previous element of the list.
    // -  8: size in bytes of the message. 12: kind of message.
    // - 16: identifier of the request. 20: address of the interface, only for the messages that are
    //       neither responses nor failures.
    // - 24: base 2 logarithm of the size of the buffer.
    // - 32: the message, as received.
    //
    // The identifiers of the requests sent to the timer interface are the bitwise negation of the
    // address of the thread structure, which is a multiple of 65536, plus its field 32. For wake-up
    // messages, the identifier is -2.
    let scheduler = wat_to_wasm::wat_to_wasm!(
        r#"
        (module
          (import "env" "memory" (memory 1 65536 shared))
          (import "scheduler" "base" (global $base i32))
          (import "interface" "wait_for_message" (func $receive (param i32 i32) (result i32)))
          (import "timer" "request" (func $timer_request (param i32 i32 i32)))
          (import "program" "init" (func $init))
          (import "program" "start" (func $start))
          (import "program" "thread_start" (func $thread_start (param i32 i32)))
          (import "program" "save_globals" (func $save_globals (param i32)))
          (import "program" "restore_globals" (func $restore_globals (param i32)))
          (import "program" "reset_globals" (func $reset_globals))
          (global $state (export "state") (mut i32) (i32.const 0))
          (global $save (export "save") (mut i32) (i32.const 0))
          (global $save_limit (export "save_limit") (mut i32) (i32.const 0))
          (global $current (mut i32) (i32.const 0))
          (global $round (mut i32) (i32.const 0))

          (func $lock
            (if (i32.atomic.rmw.cmpxchg (global.get $base) (i32.const 0) (i32.const 1)) (then
              (loop $retry
                (if (i32.atomic.rmw.xchg (global.get $base) (i32.const 2)) (then
                  (drop (memory.atomic.wait32
                    (global.get $base) (i32.const 2) (i64.const -1)))
                  (br $retry)))))))
          (func $unlock
            (if (i32.eq (i32.atomic.rmw.xchg (global.get $base) (i32.const 0)) (i32.const 2)) (then
              (drop (memory.atomic.notify (global.get $base) (i32.const 1))))))

          ;; All the functions until the next comment must be called while the lock is held.
          (func $append (param $list i32) (param $item i32) (local $last i32)
            (local.set $last (i32.load offset=4 (local.get $list)))
            (i32.store (local.get $item) (i32.const 0))
            (i32.store offset=4 (local.get $item) (local.get $last))
            (if (local.get $last)
              (then (i32.store (local.get $last) (local.get $item)))
              (else (i32.store (local.get $list) (local.get $item))))
            (i32.store offset=4 (local.get $list) (local.get $item)))
          (func $remove (param $list i32) (param $item i32) (local $next i32) (local $previous i32)
            (local.set $next (i32.load (local.get $item)))
            (local.set $previous (i32.load offset=4 (local.get $item)))
            (i32.store
              (select (local.get $previous) (local.get $list) (local.get $previous))
              (local.get $next))
            (i32.store offset=4
              (select (local.get $next) (local.get $list) (local.get $next))
              (local.get $previous)))
          ;; Wakes up a sleeping core. There must be one.
          (func $wake_sleeping
            (i32.store offset=8 (global.get $base)
              (i32.sub (i32.load offset=8 (global.get $base)) (i32.const 1)))
            (drop (i32.atomic.rmw.add offset=4 (global.get $base) (i32.const 1)))
            (drop (memory.atomic.notify offset=4 (global.get $base) (i32.const 1))))
          (func $request_wake_up
            (i32.store offset=16 (global.get $base) (i32.const 1))
            ;; `[0, 0]` in CBOR.
            (i32.store offset=256 (global.get $base) (i32.const 0x82))
            (call $timer_request
              (i32.const -2) (i32.add (global.get $base) (i32.const 256)) (i32.const 3)))
          ;; Marks a thread as ready, and wakes up a core if one is idle.
          (func $make_ready (param $thread i32)
            (if (i32.load offset=40 (local.get $thread)) (then
              (i32.store offset=44 (local.get $thread) (i32.const 1))
              (return)))
            (call $append (i32.add (global.get $base) (i32.const 40)) (local.get $thread))
            (if (i32.load offset=8 (global.get $base))
              (then (call $wake_sleeping))
              (else (if
                (i32.and
                  (i32.load offset=12 (global.get $base))
                  (i32.eqz (i32.load offset=16 (global.get $base))))
                (then (call $request_wake_up))))))
          (func $add_message_waiters (param $n i32)
            (i32.store offset=20 (global.get $base)
              (i32.add (i32.load offset=20 (global.get $base)) (local.get $n))))
          (func $free (param $buffer i32) (local $list i32)
            (local.set $list (i32.add (global.get $base)
              (i32.shl (i32.load offset=24 (local.get $buffer)) (i32.const 2))))
            (i32.store (local.get $buffer) (i32.load offset=128 (local.get $list)))
            (i32.store offset=128 (local.get $list) (local.get $buffer)))
          ;; Returns whether the thread waits for the message.
          (func $matches (param $thread i32) (param $message i32) (result i32)
            (local $filter i32) (local $is_response i32) (local $interface i32)
            (local.set $filter (i32.load offset=56 (local.get $thread)))
            (if (i32.eqz (local.get $filter)) (then (return (i32.const 1))))
            (local.set $is_response (i32.or
              (i32.eq (i32.load offset=12 (local.get $message)) (i32.const 2))
              (i32.eq (i32.load offset=12 (local.get $message)) (i32.const 5))))
            (if (i32.eq (local.get $filter) (i32.const 1)) (then
              (return (i32.and (local.get $is_response) (i32.eq
                (i32.load offset=16 (local.get $message))
                (i32.load offset=60 (local.get $thread)))))))
            (if (local.get $is_response) (then (return (i32.const 0))))
            (local.set $interface (i32.load offset=20 (local.get $message)))
            (i64.eqz (i64.or
              (i64.or
                (i64.xor (i64.load (local.get $interface))
                  (i64.load offset=64 (local.get $thread)))
                (i64.xor (i64.load offset=8 (local.get $interface))
                  (i64.load offset=72 (local.get $thread))))
              (i64.or
                (i64.xor (i64.load offset=16 (local.get $interface))
                  (i64.load offset=80 (local.get $thread)))
                (i64.xor (i64.load offset=24 (local.get $interface))
                  (i64.load offset=88 (local.get $thread)))))))
          ;; Copies the message to the buffer of the thread if it fits. Returns the size of the message.
          (func $copy (param $thread i32) (param $message i32) (result i32) (local $len i32)
            (local.set $len (i32.load offset=8 (local.get $message)))
            (if (i32.le_u (local.get $len) (i32.load offset=116 (local.get $thread))) (then
              (memory.copy (i32.load offset=112 (local.get $thread))
                (i32.add (local.get $message) (i32.const 32)) (local.get $len))))
            (local.get $len))
          ;; Ends the wait of a thread that is waiting for `memory.atomic.notify`.
          (func $end_atomic_wait (param $thread i32) (param $result i32)
            (call $remove (i32.add (global.get $base) (i32.const 48)) (local.get $thread))
            (if (i32.load offset=36 (local.get $thread)) (then
              (i32.store offset=36 (local.get $thread) (i32.const 0))
              (call $add_message_waiters (i32.const -1))))
            (i32.store offset=24 (local.get $thread) (local.get $result))
            (call $make_ready (local.get $thread)))
          (func $handle_message (param $message i32) (param $len i32)
            (local $kind i32) (local $id i32) (local $id_len i32) (local $address i32)
            (local $thread i32) (local $n i32)
            (i32.store offset=8 (local.get $message) (local.get $len))
            ;; The public key of the sender takes 34 bytes.
            (local.set $kind (i32.load8_u offset=66 (local.get $message)))
            (i32.store offset=12 (local.get $message) (local.get $kind))
            ;; Decode the identifier, which is a `uint`, or `nil` which is decoded as if it was one.
            (local.set $address (i32.add (local.get $message) (i32.const 67)))
            (local.set $id (i32.load8_u (local.get $address)))
            (local.set $id_len (i32.const 1))
            (if (i32.and
                (i32.ge_u (local.get $id) (i32.const 0x18))
                (i32.le_u (local.get $id) (i32.const 0x1a)))
              (then
                (local.set $n (i32.shl
                  (i32.const 1) (i32.sub (local.get $id) (i32.const 0x18))))
                (local.set $id_len (i32.add (local.get $n) (i32.const 1)))
                (local.set $id (i32.const 0))
                (loop $next
                  (local.set $address (i32.add (local.get $address) (i32.const 1)))
                  (local.set $id (i32.or
                    (i32.shl (local.get $id) (i32.const 8))
                    (i32.load8_u (local.get $address))))
                  (br_if $next (local.tee $n (i32.sub (local.get $n) (i32.const 1)))))))
            (i32.store offset=16 (local.get $message) (local.get $id))

            (block $not_response
              (br_if $not_response (i32.eqz (i32.or
                (i32.eq (local.get $kind) (i32.const 2))
                (i32.eq (local.get $kind) (i32.const 5)))))
              (if (i32.eq (local.get $id) (i32.const -2)) (then
                (i32.store offset=16 (global.get $base) (i32.const 0))
                (call $free (local.get $message))
                (return)))
              ;; Check whether this is a timeout.
              (local.set $n (i32.xor (local.get $id) (i32.const -1)))
              (if (i32.and (local.get $n) (i32.const 0xffff)) (then
                (local.set $address (i32.and (local.get $n) (i32.const 0xffff0000)))
                (local.set $thread (i32.add (global.get $base) (i32.const 65536)))
                (block $not_found
                  (loop $next
                    (if (i32.ne (local.get $thread) (local.get $address)) (then
                      (local.set $thread (if (result i32)
                        (i32.eq (local.get $thread)
                          (i32.add (global.get $base) (i32.const 65536)))
                        (then (i32.load offset=28 (global.get $base)))
                        (else (i32.load offset=8 (local.get $thread)))))
                      (br_if $not_found (i32.eqz (local.get $thread)))
                      (br $next))))
                  (if (i32.and
                      (i32.load offset=36 (local.get $thread))
                      (i32.eq (i32.load offset=32 (local.get $thread))
                        (i32.and (local.get $n) (i32.const 0xffff))))
                    (then (call $end_atomic_wait (local.get $thread) (i32.const 2))))
                  (call $free (local.get $message))
                  (return)))))
            ;; The interface follows the identifier for requests and notifications, and is the entire
            ;; content for the creation and termination of users.
            (i32.store offset=20 (local.get $message)
              (if (result i32) (i32.le_u (local.get $kind) (i32.const 1))
                (then (i32.add (local.get $message)
                  (i32.add (local.get $id_len) (i32.const 69))))
                (else (i32.add (local.get $message) (local.get $len)))))

            ;; Give the message to the first thread that waits for it and whose buffer is large enough.
            ;; The threads whose buffer is too small are resumed, but don't receive the message.
            (local.set $thread (i32.load offset=56 (global.get $base)))
            (block $end
              (loop $next
                (br_if $end (i32.eqz (local.get $thread)))
                (local.set $n (i32.load (local.get $thread)))
                (if (call $matches (local.get $thread) (local.get $message)) (then
                  (call $remove (i32.add (global.get $base) (i32.const 56)) (local.get $thread))
                  (call $add_message_waiters (i32.const -1))
                  (i32.store offset=24 (local.get $thread)
                    (call $copy (local.get $thread) (local.get $message)))
                  (call $make_ready (local.get $thread))
                  (if (i32.le_u (local.get $len) (i32.load offset=116 (local.get $thread))) (then
                    (call $free (local.get $message))
                    (return)))))
                (local.set $thread (local.get $n))
                (br $next)))
            (call $append (i32.add (global.get $base) (i32.const 64)) (local.get $message)))

          ;; From here on, the functions must be called while the lock isn't held.

          ;; Returns a message buffer that can contain a message of the given size.
          (func $allocate (param $len i32) (result i32)
            (local $class i32) (local $list i32) (local $buffer i32) (local $n i32)
            (local.set $class (i32.const 12))
            (if (i32.gt_u (local.get $len) (i32.const 4064)) (then
              (local.set $class (i32.sub (i32.const 32)
                (i32.clz (i32.or (i32.add (local.get $len) (i32.const 31)) (i32.const 32768)))))))
            (local.set $list (i32.add (global.get $base)
              (i32.shl (local.get $class) (i32.const 2))))
            (call $lock)
            (local.set $buffer (i32.load offset=128 (local.get $list)))
            (if (i32.eqz (local.get $buffer)) (then
              ;; Small buffers are allocated 16 at a time.
              (local.set $n (select (i32.const 16) (i32.const 1)
                (i32.eq (local.get $class) (i32.const 12))))
              (local.set $buffer (memory.grow (i32.shr_u
                (i32.add (i32.shl (i32.const 1) (local.get $class)) (i32.const 65535))
                (i32.const 16))))
              (if (i32.eq (local.get $buffer) (i32.const -1)) (then unreachable))
              (local.set $buffer (i32.shl (local.get $buffer) (i32.const 16)))
              (loop $next
                (i32.store offset=24 (local.get $buffer) (local.get $class))
                (call $free (local.get $buffer))
                (local.set $buffer (i32.add (local.get $buffer) (i32.const 4096)))
                (br_if $next (local.tee $n (i32.sub (local.get $n) (i32.const 1)))))
              (local.set $buffer (i32.load offset=128 (local.get $list)))))
            (i32.store offset=128 (local.get $list) (i32.load (local.get $buffer)))
            (call $unlock)
            (local.get $buffer))

          ;; Waits for a message and handles it. Field 12 must have been set to 1.
          (func $receive_message (local $message i32) (local $len i32) (local $capacity i32)
            (local.set $capacity (i32.const 4064))
            (loop $retry
              (local.set $message (call $allocate (local.get $capacity)))
              (local.set $len (call $receive
                (i32.add (local.get $message) (i32.const 32)) (local.get $capacity)))
              (call $lock)
              (if (i32.gt_u (local.get $len) (local.get $capacity)) (then
                (call $free (local.get $message))
                (call $unlock)
                (local.set $capacity (local.get $len))
                (br $retry))))
            (i32.store offset=12 (global.get $base) (i32.const 0))
            (call $handle_message (local.get $message) (local.get $len))
            (call $unlock))

          ;; Runs a thread until it is suspended or ends.
          (func $run (param $thread i32)
            (global.set $current (local.get $thread))
            (global.set $save_limit (i32.add (local.get $thread) (i32.const 1245184)))
            (if (i32.load offset=52 (local.get $thread))
              (then
                (call $restore_globals (i32.add (local.get $thread) (i32.const 128)))
                (global.set $save (i32.load offset=48 (local.get $thread)))
                (global.set $state (i32.const 2)))
              (else
                (call $reset_globals)
                (i32.store offset=52 (local.get $thread) (i32.const 1))))
            (block $suspended
              (if (i32.eqz (i32.load offset=12 (local.get $thread))) (then
                (call $init)
                (br_if $suspended (global.get $state))
                (i32.store offset=12 (local.get $thread) (i32.const 1))))
              (if (i32.eq (local.get $thread) (i32.add (global.get $base) (i32.const 65536)))
                (then
                  (call $start)
                  (br_if $suspended (global.get $state))
                  ;; The end of the main thread ends the program, and this is the only way to do so.
                  unreachable))
              (call $thread_start
                (i32.load offset=16 (local.get $thread)) (i32.load offset=20 (local.get $thread)))
              (br_if $suspended (global.get $state))
              (call $lock)
              (i32.store (local.get $thread) (i32.load offset=32 (global.get $base)))
              (i32.store offset=32 (global.get $base) (local.get $thread))
              (call $unlock)
              (return))
            (global.set $state (i32.const 0))
            (call $save_globals (i32.add (local.get $thread) (i32.const 128)))
            (i32.store offset=48 (local.get $thread) (global.get $save))
            (call $lock)
            (i32.store offset=40 (local.get $thread) (i32.const 0))
            (if (i32.load offset=44 (local.get $thread)) (then
              (i32.store offset=44 (local.get $thread) (i32.const 0))
              (call $make_ready (local.get $thread))))
            (call $unlock))

          (func (export "main") (param $core i32) (local $thread i32) (local $n i32)
            (if (i32.eqz (local.get $core)) (then
              (call $lock)
              (call $make_ready (i32.add (global.get $base) (i32.const 65536)))
              (call $unlock)))
            (loop $next
              (call $lock)

              ;; Even if there are always threads ready to run, messages must be received from time to
              ;; time. Requesting a wake-up message makes it possible to not wait.
              (global.set $round (i32.add (global.get $round) (i32.const 1)))
              (if (i32.eqz (i32.and (global.get $round) (i32.const 63))) (then
                (if (i32.and
                    (i32.ne (i32.load offset=20 (global.get $base)) (i32.const 0))
                    (i32.eqz (i32.load offset=12 (global.get $base))))
                  (then
                    (if (i32.eqz (i32.load offset=16 (global.get $base)))
                      (then (call $request_wake_up)))
                    (loop $receive_next
                      (i32.store offset=12 (global.get $base) (i32.const 1))
                      (call $unlock)
                      (call $receive_message)
                      (call $lock)
                      (br_if $receive_next (i32.and
                        (i32.load offset=16 (global.get $base))
                        (i32.eqz (i32.load offset=12 (global.get $base))))))))))

              (local.set $thread (i32.load offset=40 (global.get $base)))
              (if (local.get $thread) (then
                (call $remove (i32.add (global.get $base) (i32.const 40)) (local.get $thread))
                ;; If there is something else to do, let a sleeping core do it.
                (if (i32.and
                    (i32.ne (i32.load offset=8 (global.get $base)) (i32.const 0))
                    (i32.or
                      (i32.ne (i32.load offset=40 (global.get $base)) (i32.const 0))
                      (i32.and
                        (i32.ne (i32.load offset=20 (global.get $base)) (i32.const 0))
                        (i32.eqz (i32.load offset=12 (global.get $base))))))
                  (then (call $wake_sleeping)))
                (call $unlock)
                (call $run (local.get $thread))
                (br $next)))

              (if (i32.and
                  (i32.ne (i32.load offset=20 (global.get $base)) (i32.const 0))
                  (i32.eqz (i32.load offset=12 (global.get $base))))
                (then
                  (i32.store offset=12 (global.get $base) (i32.const 1))
                  (call $unlock)
                  (call $receive_message)
                  (br $next)))

              ;; Nothing to do. Sleep until told to wake up.
              (i32.store offset=8 (global.get $base)
                (i32.add (i32.load offset=8 (global.get $base)) (i32.const 1)))
              (call $unlock)
              (loop $sleep
                (local.set $n (i32.atomic.load offset=4 (global.get $base)))
                (if (i32.eqz (local.get $n)) (then
                  (drop (memory.atomic.wait32 offset=4
                    (global.get $base) (i32.const 0) (i64.const -1)))
                  (br $sleep)))
                (br_if $sleep (i32.ne (local.get $n) (i32.atomic.rmw.cmpxchg offset=4
                  (global.get $base) (local.get $n)
                  (i32.sub (local.get $n) (i32.const 1))))))
              (br $next)))

          ;; From here on, functions called by the program. The ones that return after having set
          ;; `$state` to 1 are called again when the thread is resumed, with the same parameters.
          (func (export "spawn") (param $arg i32) (result i32) (local $thread i32) (local $tid i32)
            (call $lock)
            (local.set $thread (i32.load offset=32 (global.get $base)))
            (if (local.get $thread)
              (then (i32.store offset=32 (global.get $base) (i32.load (local.get $thread))))
              (else
                (local.set $thread (memory.grow (i32.const 19)))
                (if (i32.eq (local.get $thread) (i32.const -1)) (then
                  (call $unlock)
                  (return (i32.const -1))))
                (local.set $thread (i32.shl (local.get $thread) (i32.const 16)))
                (i32.store offset=8 (local.get $thread) (i32.load offset=28 (global.get $base)))
                (i32.store offset=28 (global.get $base) (local.get $thread))))
            ;; Identifiers must be between 1 and 0x1fffffff.
            (local.set $tid (i32.add (i32.const 1)
              (i32.rem_u (i32.load offset=24 (global.get $base)) (i32.const 0x1fffffff))))
            (i32.store offset=24 (global.get $base) (local.get $tid))
            (i32.store offset=12 (local.get $thread) (i32.const 0))
            (i32.store offset=16 (local.get $thread) (local.get $tid))
            (i32.store offset=20 (local.get $thread) (local.get $arg))
            (i32.store offset=52 (local.get $thread) (i32.const 0))
            (call $make_ready (local.get $thread))
            (call $unlock)
            (local.get $tid))

          (func (export "scratch") (result i32) (i32.add (global.get $current) (i32.const 65536)))

          ;; Starts suspending the current thread. `$ready` is 1 if it must be run again as soon as
          ;; possible. The lock must be held, and is released.
          (func $suspend (param $ready i32)
            (i32.store offset=40 (global.get $current) (i32.const 1))
            (i32.store offset=44 (global.get $current) (local.get $ready))
            (call $unlock)
            (global.set $save (i32.add (global.get $current) (i32.const 196608)))
            (global.set $state (i32.const 1)))

          (func (export "yield") (result i32)
            (if (global.get $state) (then
              (global.set $state (i32.const 0))
              (return (i32.const 0))))
            (call $lock)
            ;; If a message must be received, a thread that calls this function in a loop must not
            ;; prevent it from being received.
            (if
              (i32.or
                (i32.ne (i32.load offset=40 (global.get $base)) (i32.const 0))
                (i32.and
                  (i32.ne (i32.load offset=20 (global.get $base)) (i32.const 0))
                  (i32.eqz (i32.load offset=12 (global.get $base)))))
              (then (call $suspend (i32.const 1)))
              (else (call $unlock)))
            (i32.const 0))

          (func (export "notify") (param $address i32) (param $count i32) (param $offset i32)
            (result i32) (local $thread i32) (local $next i32) (local $n i32)
            (local.set $offset (i32.add (local.get $offset) (local.get $address)))
            (if (i32.lt_u (local.get $offset) (local.get $address)) (then unreachable))
            ;; Traps if the address is invalid.
            (drop (i32.atomic.load (local.get $offset)))
            (call $lock)
            (local.set $thread (i32.load offset=48 (global.get $base)))
            (block $end
              (loop $next_thread
                (br_if $end (i32.eqz (local.get $thread)))
                (br_if $end (i32.ge_u (local.get $n) (local.get $count)))
                (local.set $next (i32.load (local.get $thread)))
                (if (i32.eq (i32.load offset=28 (local.get $thread)) (local.get $offset)) (then
                  (call $end_atomic_wait (local.get $thread) (i32.const 0))
                  (local.set $n (i32.add (local.get $n) (i32.const 1)))))
                (local.set $thread (local.get $next))
                (br $next_thread)))
            (call $unlock)
            (local.get $n))

          (func $wait (param $address i32) (param $expected i64) (param $timeout i64)
            (param $offset i32) (param $is_64 i32) (result i32)
            (local $value i64) (local $request i32) (local $n i32)
            (if (global.get $state) (then
              (global.set $state (i32.const 0))
              (return (i32.load offset=24 (global.get $current)))))
            (local.set $offset (i32.add (local.get $offset) (local.get $address)))
            (if (i32.lt_u (local.get $offset) (local.get $address)) (then unreachable))
            (call $lock)
            ;; The value must be read while the lock is held, as otherwise another thread could modify
            ;; it and call `notify` before this thread is in the list.
            (local.set $value (if (result i64) (local.get $is_64)
              (then (i64.atomic.load (local.get $offset)))
              (else (i64.atomic.load32_u (local.get $offset)))))
            (if (i64.ne (local.get $value) (local.get $expected)) (then
              (call $unlock)
              (return (i32.const 1))))
            (if (i64.eqz (local.get $timeout)) (then
              (call $unlock)
              (return (i32.const 2))))
            (i32.store offset=28 (global.get $current) (local.get $offset))
            (call $append (i32.add (global.get $base) (i32.const 48)) (global.get $current))
            (if (i64.gt_s (local.get $timeout) (i64.const 0)) (then
              (i32.store offset=36 (global.get $current) (i32.const 1))
              (call $add_message_waiters (i32.const 1))
              (local.set $n (i32.add (i32.const 1)
                (i32.rem_u (i32.load offset=32 (global.get $current)) (i32.const 65535))))
              (i32.store offset=32 (global.get $current) (local.get $n))
              (local.set $request (i32.add (global.get $current) (i32.const 96)))))
            (call $suspend (i32.const 0))
            (if (local.get $request) (then
              ;; `[0, timeout]` in CBOR, where the timeout takes 8 bytes in big endian.
              (local.set $address (i32.xor
                (i32.or (global.get $current) (local.get $n)) (i32.const -1)))
              (i32.store (local.get $request) (i32.const 0x1b0082))
              (local.set $n (i32.const 8))
              (loop $next
                (i64.store8 offset=2
                  (i32.add (local.get $request) (local.get $n)) (local.get $timeout))
                (local.set $timeout (i64.shr_u (local.get $timeout) (i64.const 8)))
                (br_if $next (local.tee $n (i32.sub (local.get $n) (i32.const 1)))))
              (call $timer_request (local.get $address) (local.get $request) (i32.const 11))))
            (i32.const 0))
          (func (export "wait32") (param i32 i32 i64 i32) (result i32)
            (call $wait (local.get 0) (i64.extend_i32_u (local.get 1)) (local.get 2)
              (local.get 3) (i32.const 0)))
          (func (export "wait64") (param i32 i64 i64 i32) (result i32)
            (call $wait (local.get 0) (local.get 1) (local.get 2)
              (local.get 3) (i32.const 1)))

          ;; `$parameter` is the identifier of the request or the address of the interface.
          (func $wait_message (param $filter i32) (param $parameter i32) (param $buffer i32)
            (param $buffer_len i32) (result i32) (local $message i32)
            (if (global.get $state) (then
              (global.set $state (i32.const 0))
              (return (i32.load offset=24 (global.get $current)))))
            (if (i64.gt_u
                (i64.add (i64.extend_i32_u (local.get $buffer))
                  (i64.extend_i32_u (local.get $buffer_len)))
                (i64.shl (i64.extend_i32_u (memory.size)) (i64.const 16)))
              (then unreachable))
            (i32.store offset=56 (global.get $current) (local.get $filter))
            (i32.store offset=60 (global.get $current) (local.get $parameter))
            (i32.store offset=112 (global.get $current) (local.get $buffer))
            (i32.store offset=116 (global.get $current) (local.get $buffer_len))
            (if (i32.eq (local.get $filter) (i32.const 2)) (then
              (memory.copy (i32.add (global.get $current) (i32.const 64))
                (local.get $parameter) (i32.const 32))))
            (call $lock)
            (local.set $message (i32.load offset=64 (global.get $base)))
            (block $not_found
              (loop $next
                (br_if $not_found (i32.eqz (local.get $message)))
                (if (call $matches (global.get $current) (local.get $message)) (then
                  (local.set $parameter (call $copy (global.get $current) (local.get $message)))
                  (if (i32.le_u (local.get $parameter) (local.get $buffer_len)) (then
                    (call $remove
                      (i32.add (global.get $base) (i32.const 64)) (local.get $message))
                    (call $free (local.get $message))))
                  (call $unlock)
                  (return (local.get $parameter))))
                (local.set $message (i32.load (local.get $message)))
                (br $next)))
            (call $append (i32.add (global.get $base) (i32.const 56)) (global.get $current))
            (call $add_message_waiters (i32.const 1))
            (call $suspend (i32.const 0))
            (i32.const 0))
          (func (export "wait_for_message") (param i32 i32) (result i32)
            (call $wait_message (i32.const 0) (i32.const 0) (local.get 0) (local.get 1)))
          (func (export "wait_for_response") (param i32 i32 i32) (result i32)
            (call $wait_message (i32.const 1) (local.get 0) (local.get 1) (local.get 2)))
          (func (export "wait_for_interface_message") (param i32 i32 i32) (result i32)
            (call $wait_message (i32.const 2) (local.get 0) (local.get 1) (local.get 2))))
        "#
    );

    // Gather information about the module.
    // For each type index, the function type if it is a function type.
    let mut func_types = Vec::<Option<wasmparser::FuncType>>::new();
    // For each function index, the index of its type.
    let mut functions_types_indices = Vec::<u32>::new();
    // For each imported function, what replaces it.
    let mut function_imports = Vec::<FunctionImport<'_>>::new();
    let mut memory_pages = 0;
    // For each tag index, the index of its type.
    let mut tags = Vec::<u32>::new();
    let mut num_globals = 0u32;
    // Index, type, and initial value of the mutable globals.
    let mut mutable_globals = Vec::new();
    let mut start_function = None;
    let mut start_export = None;
    let mut thread_start_export = None;
    // For each function index, `true` if a table might contain the function.
    let mut in_table = Vec::<bool>::new();
    // For each defined function, the functions that it calls, and the types of the functions that it
    // calls through a table. Waiting instructions aren't included.
    let mut calls = Vec::<(Vec<u32>, Vec<u32>)>::new();
    // For each function index, `true` if the function can suspend the thread.
    let mut can_suspend = Vec::<bool>::new();
    for payload in wasmparser::Parser::new(0).parse_all(wasm) {
        match payload.map_err(Error::InvalidWasm)? {
            wasmparser::Payload::TypeSection(section) => {
                for rec_group in section {
                    for sub_type in rec_group.map_err(Error::InvalidWasm)?.into_types() {
                        func_types.push(match sub_type.composite_type.inner {
                            wasmparser::CompositeInnerType::Func(func_type) => Some(func_type),
                            _ => None,
                        });
                    }
                }
            }
            wasmparser::Payload::ImportSection(section) => {
                for import in section.into_imports() {
                    let import = import.map_err(Error::InvalidWasm)?;
                    match import.ty {
                        wasmparser::TypeRef::Func(type_index)
                        | wasmparser::TypeRef::FuncExact(type_index) => {
                            functions_types_indices.push(type_index);
                            let func_type = usize::try_from(type_index)
                                .ok()
                                .and_then(|index| func_types.get(index))
                                .and_then(Option::as_ref)
                                .unwrap_or_else(|| unreachable!());
                            // Imports with a wrong signature are kept, and will be refused by Redshirt.
                            let is_wait = import.module == "interface"
                                && func_type.results() == [wasmparser::ValType::I32]
                                && func_type
                                    .params()
                                    .iter()
                                    .all(|param| *param == wasmparser::ValType::I32)
                                && matches!(
                                    (import.name, func_type.params().len()),
                                    ("wait_for_message", 2)
                                        | ("wait_for_response" | "wait_for_interface_message", 3)
                                );
                            let is_threads = import.module == "redshirt-threads";
                            can_suspend.push(is_wait || (is_threads && import.name == "yield"));
                            function_imports.push(if is_wait || is_threads {
                                FunctionImport::Scheduler(import.name)
                            } else {
                                FunctionImport::Kept
                            });
                        }
                        wasmparser::TypeRef::Global(_) => num_globals += 1,
                        wasmparser::TypeRef::Tag(tag) => tags.push(tag.func_type_idx),
                        _ => {}
                    }
                }
            }
            wasmparser::Payload::FunctionSection(section) => {
                for type_index in section {
                    functions_types_indices.push(type_index.map_err(Error::InvalidWasm)?);
                }
                can_suspend.resize(functions_types_indices.len(), false);
                in_table.resize(functions_types_indices.len(), false);
            }
            wasmparser::Payload::MemorySection(section) => {
                for memory in section {
                    memory_pages = memory.map_err(Error::InvalidWasm)?.initial;
                }
            }
            wasmparser::Payload::TagSection(section) => {
                for tag in section {
                    tags.push(tag.map_err(Error::InvalidWasm)?.func_type_idx);
                }
            }
            wasmparser::Payload::GlobalSection(section) => {
                for global in section {
                    let global = global.map_err(Error::InvalidWasm)?;
                    for operator in global.init_expr.get_operators_reader() {
                        if let wasmparser::Operator::RefFunc { function_index } =
                            operator.map_err(Error::InvalidWasm)?
                        {
                            in_table[to_usize(function_index)] = true;
                        }
                    }
                    if global.ty.mutable {
                        mutable_globals.push((
                            num_globals,
                            global.ty.content_type,
                            global.init_expr,
                        ));
                    }
                    num_globals += 1;
                }
            }
            wasmparser::Payload::ExportSection(section) => {
                for export in section {
                    let export = export.map_err(Error::InvalidWasm)?;
                    match export.name {
                        "_start" => start_export = Some(export.index),
                        "wasi_thread_start" => thread_start_export = Some(export.index),
                        _ => {}
                    }
                }
            }
            wasmparser::Payload::StartSection { func, .. } => start_function = Some(func),
            wasmparser::Payload::ElementSection(section) => {
                for element in section {
                    let mut functions = Vec::new();
                    match element.map_err(Error::InvalidWasm)?.items {
                        wasmparser::ElementItems::Functions(items) => {
                            for function in items {
                                functions.push(function.map_err(Error::InvalidWasm)?);
                            }
                        }
                        wasmparser::ElementItems::Expressions(_, items) => {
                            for expr in items {
                                for operator in
                                    expr.map_err(Error::InvalidWasm)?.get_operators_reader()
                                {
                                    if let wasmparser::Operator::RefFunc { function_index } =
                                        operator.map_err(Error::InvalidWasm)?
                                    {
                                        functions.push(function_index);
                                    }
                                }
                            }
                        }
                    }
                    for function in functions {
                        in_table[to_usize(function)] = true;
                    }
                }
            }
            wasmparser::Payload::CodeSectionEntry(body) => {
                let mut direct = Vec::new();
                let mut indirect = Vec::new();
                for operator in body.get_operators_reader().map_err(Error::InvalidWasm)? {
                    match operator.map_err(Error::InvalidWasm)? {
                        wasmparser::Operator::Call { function_index }
                        | wasmparser::Operator::ReturnCall { function_index } => {
                            direct.push(function_index);
                        }
                        wasmparser::Operator::CallIndirect { type_index, .. }
                        | wasmparser::Operator::ReturnCallIndirect { type_index, .. }
                        | wasmparser::Operator::CallRef { type_index }
                        | wasmparser::Operator::ReturnCallRef { type_index } => {
                            indirect.push(type_index);
                        }
                        wasmparser::Operator::RefFunc { function_index } => {
                            in_table[to_usize(function_index)] = true;
                        }
                        wasmparser::Operator::MemoryAtomicWait32 { .. }
                        | wasmparser::Operator::MemoryAtomicWait64 { .. } => {
                            can_suspend[function_imports.len() + calls.len()] = true;
                        }
                        _ => {}
                    }
                }
                direct.sort_unstable();
                direct.dedup();
                indirect.sort_unstable();
                indirect.dedup();
                calls.push((direct, indirect));
            }
            _ => {}
        }
    }

    // Two types can be identical, in which case the first one is used.
    let canonical_types = func_types
        .iter()
        .map(|ty| {
            func_types
                .iter()
                .position(|other| other == ty)
                .unwrap_or_else(|| unreachable!())
        })
        .collect::<Vec<_>>();

    // Find all the functions that can suspend the thread, by going from callee to caller.
    // For each function, its callers, and for each type, the functions that call it through a table.
    let mut callers = vec![Vec::new(); functions_types_indices.len()];
    let mut indirect_callers = vec![Vec::new(); func_types.len()];
    for (index, (direct, indirect)) in calls.into_iter().enumerate() {
        let caller = function_imports.len() + index;
        for callee in direct {
            callers[to_usize(callee)].push(caller);
        }
        for ty in indirect {
            indirect_callers[canonical_types[to_usize(ty)]].push(caller);
        }
    }
    let mut type_can_suspend = vec![false; func_types.len()];
    let mut to_visit = can_suspend
        .iter()
        .enumerate()
        .filter(|(_, can_suspend)| **can_suspend)
        .map(|(index, _)| index)
        .collect::<Vec<_>>();
    while let Some(function) = to_visit.pop() {
        let mut new_callers = core::mem::take(&mut callers[function]);
        if in_table[function] {
            let ty = canonical_types[to_usize(functions_types_indices[function])];
            type_can_suspend[ty] = true;
            new_callers.append(&mut indirect_callers[ty]);
        }
        for caller in new_callers {
            if !can_suspend[caller] {
                can_suspend[caller] = true;
                to_visit.push(caller);
            }
        }
    }

    // Find the content of the scheduler. It is always valid, as it is known at compile time.
    let mut scheduler_exports = hashbrown::HashMap::<_, _, fnv::FnvBuildHasher>::default();
    let mut scheduler_function_imports = Vec::new();
    let mut num_scheduler_types = 0;
    let mut scheduler_functions = Vec::new();
    let mut scheduler_types = None;
    let mut scheduler_globals = None;
    let mut scheduler_code = None;
    for payload in wasmparser::Parser::new(0).parse_all(&scheduler) {
        match payload.map_err(Error::InvalidWasm)? {
            wasmparser::Payload::TypeSection(section) => {
                num_scheduler_types = section.count();
                scheduler_types = Some(section);
            }
            wasmparser::Payload::ImportSection(section) => {
                for import in section.into_imports() {
                    let import = import.map_err(Error::InvalidWasm)?;
                    if let wasmparser::TypeRef::Func(ty) = import.ty {
                        scheduler_function_imports.push((import.module, import.name, ty));
                    }
                }
            }
            wasmparser::Payload::FunctionSection(section) => {
                for ty in section {
                    scheduler_functions.push(ty.map_err(Error::InvalidWasm)?);
                }
            }
            wasmparser::Payload::GlobalSection(section) => scheduler_globals = Some(section),
            wasmparser::Payload::ExportSection(section) => {
                for export in section {
                    let export = export.map_err(Error::InvalidWasm)?;
                    scheduler_exports.insert(export.name, to_usize(export.index));
                }
            }
            wasmparser::Payload::CodeSectionStart {
                unchecked_range: range,
                ..
            } => {
                let range = to_usize_range(range);
                scheduler_code = Some(
                    wasmparser::CodeSectionReader::new(wasmparser::BinaryReader::new(
                        &scheduler[range],
                        0,
                    ))
                    .map_err(Error::InvalidWasm)?,
                );
            }
            _ => {}
        }
    }
    let (Some(scheduler_types), Some(scheduler_globals), Some(scheduler_code)) =
        (scheduler_types, scheduler_globals, scheduler_code)
    else {
        unreachable!()
    };

    // Types of the values of the exceptions, for each tag.
    let tags_values = tags
        .iter()
        .map(|ty| {
            func_types[to_usize(*ty)]
                .as_ref()
                .unwrap_or_else(|| unreachable!())
                .params()
                .iter()
                .map(|ty| match SavedType::from_wasm(*ty)? {
                    // TODO: support exceptions that contain references to other exceptions; as the chain of
                    // exceptions can have any length, they can't be saved in a space with a fixed size
                    SavedType::ExnRef => Err(Error::UnsupportedThreadedFunction),
                    ty => Ok(ty),
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .collect::<Result<Vec<_>, _>>()?;

    // The functions of the output are the imports of the module that are kept, the imports of the
    // scheduler that aren't provided by the program, the functions defined by the module, the ones
    // defined by the scheduler, then the generated ones: `init` if there is no start function,
    // `save_globals`, `restore_globals`, and `reset_globals`, plus `store_exception` and
    // `load_exception` if there is at least one tag.
    let num_types = to_u32(func_types.len());
    let num_kept_imports = to_u32(
        function_imports
            .iter()
            .filter(|import| matches!(import, FunctionImport::Kept))
            .count(),
    );
    let first_defined = num_kept_imports
        + to_u32(
            scheduler_function_imports
                .iter()
                .filter(|(module, ..)| *module != "program")
                .count(),
        );
    let num_defined = to_u32(functions_types_indices.len() - function_imports.len());
    let first_scheduler_function = first_defined + num_defined;
    let first_generated_function = first_scheduler_function + to_u32(scheduler_functions.len());

    let mut added_imports = Vec::new();
    let mut scheduler_function_indices = Vec::new();
    for (module, name, ty) in &scheduler_function_imports {
        let program_function = match (*module, *name) {
            ("program", "start") => start_export,
            ("program", "thread_start") => thread_start_export,
            ("program", "init") => start_function,
            _ => None,
        };
        scheduler_function_indices.push(match (*module, *name) {
            _ if let Some(index) = program_function => {
                // These functions can be imports in theory, but the scheduler doesn't support it.
                index
                    .checked_sub(to_u32(function_imports.len()))
                    .map(|index| first_defined + index)
                    .ok_or(Error::UnsupportedThreadedFunction)?
            }
            ("program", "init") => first_generated_function,
            ("program", "save_globals") => first_generated_function + 1,
            ("program", "restore_globals") => first_generated_function + 2,
            ("program", "reset_globals") => first_generated_function + 3,
            _ => {
                added_imports.push((
                    if *module == "timer" {
                        interface_module_name(&timer_interface::timer::HASH)
                    } else {
                        alloc::string::String::from(*module)
                    },
                    *name,
                    num_types + *ty,
                ));
                num_kept_imports + to_u32(added_imports.len()) - 1
            }
        });
    }
    scheduler_function_indices
        .extend((0..to_u32(scheduler_functions.len())).map(|n| first_scheduler_function + n));

    // The scheduler imports one global, which is replaced with a constant and must be subtracted.
    let context = Context {
        func_types: &func_types,
        functions_types_indices: &functions_types_indices,
        can_suspend: &can_suspend,
        type_can_suspend: canonical_types
            .iter()
            .map(|ty| type_can_suspend[*ty])
            .collect::<Vec<_>>(),
        state_global: num_globals + to_u32(scheduler_exports["state"]) - 1,
        save_global: num_globals + to_u32(scheduler_exports["save"]) - 1,
        save_limit_global: num_globals + to_u32(scheduler_exports["save_limit"]) - 1,
        notify_function: scheduler_function_indices[scheduler_exports["notify"]],
        wait32_function: scheduler_function_indices[scheduler_exports["wait32"]],
        wait64_function: scheduler_function_indices[scheduler_exports["wait64"]],
        exceptions: (!tags.is_empty()).then(|| ExceptionsContext {
            size: 4 + tags_values
                .iter()
                .map(|values| values.iter().map(|ty| ty.size(None)).sum::<u32>())
                .max()
                .unwrap_or(0),
            store_function: first_generated_function + 4,
            load_function: first_generated_function + 5,
        }),
    };

    let mut next_kept = 0;
    let mut function_indices = Vec::with_capacity(functions_types_indices.len());
    for import in &function_imports {
        function_indices.push(match import {
            FunctionImport::Kept => {
                next_kept += 1;
                next_kept - 1
            }
            FunctionImport::Scheduler(name) => scheduler_function_indices[scheduler_exports[name]],
        });
    }
    function_indices.extend((0..num_defined).map(|n| first_defined + n));

    // Types of the generated functions, then, for each tag, the type of a block that pushes its values.
    let exnref = wasm_encoder::ValType::Ref(wasm_encoder::RefType::EXNREF);
    let i32_ty = wasm_encoder::ValType::I32;
    let first_generated_type = num_types + num_scheduler_types;
    let mut generated_types = vec![(vec![], vec![]), (vec![i32_ty], vec![])];
    let mut generated_functions = vec![
        first_generated_type,
        first_generated_type + 1,
        first_generated_type + 1,
        first_generated_type,
    ];
    if !tags.is_empty() {
        generated_types.push((vec![i32_ty, exnref, i32_ty], vec![]));
        generated_types.push((vec![i32_ty; 2], vec![exnref]));
        generated_functions.extend([first_generated_type + 2, first_generated_type + 3]);
    }
    let first_tag_type = first_generated_type + to_u32(generated_types.len());
    for values in &tags_values {
        generated_types.push((
            vec![],
            values.iter().map(|ty| ty.to_wasm()).collect::<Vec<_>>(),
        ));
    }

    let mut rewriter = ProgramRewriter {
        function_indices,
        function_imports: &function_imports,
        added_imports,
        added_functions: scheduler_functions
            .iter()
            .map(|ty| num_types + *ty)
            .chain(generated_functions.iter().copied())
            .collect::<Vec<_>>(),
        generated_types,
        num_generated_functions: generated_functions.len(),
        scheduler: SchedulerRewriter {
            function_indices: scheduler_function_indices.clone(),
            first_type: num_types,
            first_global: num_globals,
            base: u32::try_from(memory_pages * 65536).unwrap_or_else(|_| unreachable!()),
        },
        scheduler_types,
        scheduler_globals,
        scheduler_code,
        main_function: scheduler_function_indices[scheduler_exports["main"]],
        code: Vec::new(),
        globals_emitted: false,
    };

    // Modify the functions. This requires knowing the types of the values on the operand stack, which
    // is what the validator calculates.
    let mut validator = wasmparser::Validator::new();
    let mut allocations = wasmparser::FuncValidatorAllocations::default();
    let mut next_function = function_imports.len();
    for payload in wasmparser::Parser::new(0).parse_all(wasm) {
        let payload = payload.map_err(Error::InvalidWasm)?;
        if let wasmparser::ValidPayload::Func(function, body) =
            validator.payload(&payload).map_err(Error::InvalidWasm)?
        {
            let mut function_validator = function.into_validator(allocations);
            let new_body = if can_suspend[next_function] {
                make_suspendable(
                    &context,
                    &mut rewriter,
                    &mut function_validator,
                    &body,
                    to_usize(functions_types_indices[next_function]),
                )?
            } else {
                let mut locals = Vec::new();
                for local in body.get_locals_reader().map_err(Error::InvalidWasm)? {
                    let (count, ty) = local.map_err(Error::InvalidWasm)?;
                    locals.push((count, rewriter.val_type(ty).map_err(Error::Reencode)?));
                }
                let mut new_body = wasm_encoder::Function::new(locals);
                for operator in body.get_operators_reader().map_err(Error::InvalidWasm)? {
                    let operator = operator.map_err(Error::InvalidWasm)?;
                    if let wasmparser::Operator::MemoryAtomicNotify { memarg } = operator {
                        new_body
                            .instructions()
                            .i32_const(offset_to_i32(memarg.offset))
                            .call(context.notify_function);
                    } else {
                        new_body
                            .instruction(&rewriter.instruction(operator).map_err(Error::Reencode)?);
                    }
                }
                new_body
            };
            rewriter.code.push(new_body);
            allocations = function_validator.into_allocations();
            next_function += 1;
        }
    }

    // Generated functions.
    let mut init = wasm_encoder::Function::new([]);
    init.instructions().end();
    let mut save_globals = wasm_encoder::Function::new([]);
    let mut restore_globals = wasm_encoder::Function::new([]);
    let mut reset_globals = wasm_encoder::Function::new([]);
    for (offset, (global, ty, init_expr)) in (0u64..).step_by(8).zip(mutable_globals) {
        let ty = match SavedType::from_wasm(ty)? {
            // TODO: a reference to an exception takes more space than what is reserved for a global
            SavedType::ExnRef => return Err(Error::UnsupportedThreadedFunction),
            ty => ty,
        };
        let mut instructions = save_globals.instructions();
        instructions.local_get(0).global_get(global);
        ty.store(None, &mut instructions, offset);
        let mut instructions = restore_globals.instructions();
        instructions.local_get(0);
        ty.load(None, &mut instructions, offset);
        instructions.global_set(global);

        let mut encoded = Vec::new();
        rewriter
            .const_expr(init_expr)
            .map_err(Error::Reencode)?
            .encode(&mut encoded);
        // Remove the final `end` instruction.
        encoded.pop();
        reset_globals.raw(encoded);
        reset_globals.instructions().global_set(global);
    }
    for function in [&mut save_globals, &mut restore_globals, &mut reset_globals] {
        function.instructions().end();
    }
    rewriter
        .code
        .extend([init, save_globals, restore_globals, reset_globals]);

    // A saved reference to an exception starts with the index of its tag plus one, or with 0 if it is
    // null, and is followed with the values of the exception.
    if !tags.is_empty() {
        // `store_exception`, whose parameters are an address, the reference, and an offset.
        // Each type of value has a local variable.
        let mut value_types = tags_values.iter().flatten().copied().collect::<Vec<_>>();
        value_types.sort_unstable();
        value_types.dedup();
        let mut function = wasm_encoder::Function::new_with_locals_types(
            value_types.iter().map(|ty| ty.to_wasm()),
        );
        let mut instructions = function.instructions();
        instructions
            .local_get(0)
            .local_get(2)
            .i32_add()
            .local_tee(0)
            .i32_const(0)
            .i32_store(mem_arg(0))
            .local_get(1)
            .ref_is_null()
            .if_(wasm_encoder::BlockType::Empty)
            .return_()
            .end();
        // Throw the exception. Each tag jumps to the end of a different block.
        for ty in (first_tag_type..first_tag_type + to_u32(tags.len())).rev() {
            instructions.block(wasm_encoder::BlockType::FunctionType(ty));
        }
        instructions
            .try_table(
                wasm_encoder::BlockType::Empty,
                (0..to_u32(tags.len()))
                    .map(|tag| wasm_encoder::Catch::One { tag, label: tag })
                    .collect::<Vec<_>>(),
            )
            .local_get(1)
            .throw_ref()
            .end()
            .unreachable();
        for (tag, values) in (0i32..).zip(&tags_values) {
            instructions.end();
            let mut offset = 4 + values
                .iter()
                .map(|ty| u64::from(ty.size(None)))
                .sum::<u64>();
            for ty in values.iter().rev() {
                offset -= u64::from(ty.size(None));
                let local = 3 + value_types
                    .binary_search(ty)
                    .map(to_u32)
                    .unwrap_or_else(|_| unreachable!());
                instructions.local_set(local).local_get(0).local_get(local);
                ty.store(None, &mut instructions, offset);
            }
            instructions
                .local_get(0)
                .i32_const(tag + 1)
                .i32_store(mem_arg(0))
                .return_();
        }
        instructions.end();
        rewriter.code.push(function);

        // `load_exception`, whose parameters are an address and an offset.
        let mut function = wasm_encoder::Function::new([]);
        let mut instructions = function.instructions();
        instructions
            .local_get(0)
            .local_get(1)
            .i32_add()
            .local_set(0)
            .block(wasm_encoder::BlockType::Result(exnref))
            .try_table(
                wasm_encoder::BlockType::Empty,
                [wasm_encoder::Catch::AllRef { label: 0 }],
            );
        for (tag, values) in (0..).zip(&tags_values) {
            instructions
                .local_get(0)
                .i32_load(mem_arg(0))
                .i32_const(tag + 1)
                .i32_eq()
                .if_(wasm_encoder::BlockType::Empty);
            let mut offset = 4;
            for ty in values {
                instructions.local_get(0);
                ty.load(None, &mut instructions, offset);
                offset += u64::from(ty.size(None));
            }
            instructions.throw(tag.cast_unsigned()).end();
        }
        instructions
            .end()
            .ref_null(wasm_encoder::RefType::EXNREF.heap_type)
            .end()
            .end();
        rewriter.code.push(function);
    }

    let mut module = wasm_encoder::Module::new();
    rewriter
        .parse_core_module(&mut module, wasmparser::Parser::new(0), wasm)
        .map_err(Error::Reencode)?;
    let mut output = module.finish();

    // The start function is called by the scheduler.
    if start_function.is_some() {
        let range = wasmparser::Parser::new(0)
            .parse_all(&output)
            .find_map(|payload| match payload {
                Ok(wasmparser::Payload::StartSection { range, .. }) => Some(range),
                _ => None,
            })
            .unwrap_or_else(|| unreachable!());
        // The content of the section is a single `u32`, and is thus preceded with one byte for the
        // identifier of the section and one byte for its size.
        let range = to_usize_range(range);
        output.drain(range.start - 2..range.end);
    }

    Ok(output)
}

/// What to do with a function imported by the module.
enum FunctionImport<'a> {
    /// The import is unchanged.
    Kept,
    /// The import is replaced with the function of the scheduler that is exported with this name.
    Scheduler(&'a str),
}

/// Information used by [`make_suspendable`] that is the same for all the functions. All the indices of
/// functions and globals of the scheduler are the ones in the output.
struct Context<'a> {
    /// For each type index, the function type if it is a function type.
    func_types: &'a [Option<wasmparser::FuncType>],
    /// For each function index of the module, the index of its type.
    functions_types_indices: &'a [u32],
    /// For each function index of the module, whether calling it can suspend the thread.
    can_suspend: &'a [bool],
    /// For each type index, whether calling a function of this type through a table can suspend the
    /// thread.
    type_can_suspend: Vec<bool>,
    /// Global `$state` of the scheduler.
    state_global: u32,
    /// Global `$save` of the scheduler.
    save_global: u32,
    /// Global of the scheduler that contains the maximum value of [`Context::save_global`].
    save_limit_global: u32,
    /// Replacement for `memory.atomic.notify`. The offset is an additional parameter.
    notify_function: u32,
    /// Replacement for `memory.atomic.wait32`. The offset is an additional parameter.
    wait32_function: u32,
    /// Replacement for `memory.atomic.wait64`. The offset is an additional parameter.
    wait64_function: u32,
    /// How to save references to exceptions. `None` if the module doesn't have any tag, in which case
    /// these references are always null.
    exceptions: Option<ExceptionsContext>,
}

/// See [`Context::exceptions`].
struct ExceptionsContext {
    /// Number of bytes that a reference to an exception takes in memory.
    size: u32,
    /// Generated function that saves a reference to an exception. Its parameters are an address, the
    /// reference, and an offset to add to the address.
    store_function: u32,
    /// Generated function that returns a reference to a saved exception. Its parameters are an address,
    /// and an offset to add to the address.
    load_function: u32,
}

/// Type of a value that can be saved in memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum SavedType {
    I32,
    I64,
    F32,
    F64,
    V128,
    /// Nullable reference to an exception.
    ExnRef,
}

// The `exceptions` parameter of the functions below is the value of [`Context::exceptions`], and is only
// used by `ExnRef`.
impl SavedType {
    /// Returns an error if values of this type can't be saved in memory, which is the case of
    /// references other than `exnref`.
    fn from_wasm(ty: wasmparser::ValType) -> Result<Self, Error> {
        Ok(match ty {
            wasmparser::ValType::I32 => SavedType::I32,
            wasmparser::ValType::I64 => SavedType::I64,
            wasmparser::ValType::F32 => SavedType::F32,
            wasmparser::ValType::F64 => SavedType::F64,
            wasmparser::ValType::V128 => SavedType::V128,
            wasmparser::ValType::Ref(wasmparser::RefType::EXNREF) => SavedType::ExnRef,
            wasmparser::ValType::Ref(_) => return Err(Error::UnsupportedThreadedFunction),
        })
    }

    /// Returns the corresponding Wasm type.
    fn to_wasm(self) -> wasm_encoder::ValType {
        match self {
            SavedType::I32 => wasm_encoder::ValType::I32,
            SavedType::I64 => wasm_encoder::ValType::I64,
            SavedType::F32 => wasm_encoder::ValType::F32,
            SavedType::F64 => wasm_encoder::ValType::F64,
            SavedType::V128 => wasm_encoder::ValType::V128,
            SavedType::ExnRef => wasm_encoder::ValType::Ref(wasm_encoder::RefType::EXNREF),
        }
    }

    /// Returns the number of bytes that the value takes in memory.
    fn size(self, exceptions: Option<&ExceptionsContext>) -> u32 {
        match self {
            SavedType::I32 | SavedType::F32 => 4,
            SavedType::I64 | SavedType::F64 => 8,
            SavedType::V128 => 16,
            SavedType::ExnRef => exceptions.map_or(0, |exceptions| exceptions.size),
        }
    }

    /// Appends the instruction that loads a value of this type.
    fn load(
        self,
        exceptions: Option<&ExceptionsContext>,
        instructions: &mut wasm_encoder::InstructionSink<'_>,
        offset: u64,
    ) {
        match self {
            SavedType::I32 => instructions.i32_load(mem_arg(offset)),
            SavedType::I64 => instructions.i64_load(mem_arg(offset)),
            SavedType::F32 => instructions.f32_load(mem_arg(offset)),
            SavedType::F64 => instructions.f64_load(mem_arg(offset)),
            SavedType::V128 => instructions.v128_load(mem_arg(offset)),
            SavedType::ExnRef => match exceptions {
                Some(exceptions) => instructions
                    .i32_const(offset_to_i32(offset))
                    .call(exceptions.load_function),
                None => instructions
                    .drop()
                    .ref_null(wasm_encoder::RefType::EXNREF.heap_type),
            },
        };
    }

    /// Appends the instruction that stores a value of this type.
    fn store(
        self,
        exceptions: Option<&ExceptionsContext>,
        instructions: &mut wasm_encoder::InstructionSink<'_>,
        offset: u64,
    ) {
        match self {
            SavedType::I32 => instructions.i32_store(mem_arg(offset)),
            SavedType::I64 => instructions.i64_store(mem_arg(offset)),
            SavedType::F32 => instructions.f32_store(mem_arg(offset)),
            SavedType::F64 => instructions.f64_store(mem_arg(offset)),
            SavedType::V128 => instructions.v128_store(mem_arg(offset)),
            SavedType::ExnRef => match exceptions {
                Some(exceptions) => instructions
                    .i32_const(offset_to_i32(offset))
                    .call(exceptions.store_function),
                None => instructions.drop().drop(),
            },
        };
    }

    /// Appends the instruction that pushes an arbitrary value of this type.
    fn dummy(self, instructions: &mut wasm_encoder::InstructionSink<'_>) {
        match self {
            SavedType::I32 => instructions.i32_const(0),
            SavedType::I64 => instructions.i64_const(0),
            SavedType::F32 => instructions.f32_const(0.0.into()),
            SavedType::F64 => instructions.f64_const(0.0.into()),
            SavedType::V128 => instructions.v128_const(0),
            SavedType::ExnRef => instructions.ref_null(wasm_encoder::RefType::EXNREF.heap_type),
        };
    }
}

/// Site, or block that contains at least one site. See the documentation of the module.
struct Item {
    /// Index of the operator that does the call or that starts the block.
    operator: usize,
    /// Number of the first site of the item.
    first_site: u32,
}

/// Block being translated by [`make_suspendable`].
struct Block {
    /// Number of labels that existed in the output before the one of this block.
    label: u32,
    /// Items of the block, or, for an `if`, of its current branch. Each item is preceded with the end
    /// of a block of the output.
    items: vec::IntoIter<Item>,
    /// Height of the operand stack at the start of the block, not including its parameters.
    height: usize,
    /// If the block is an item, contains the types of the values that are on the operand stack
    /// below the block and that must be loaded from local variables at the end of the block, starting
    /// with the one at the height of the parent.
    below: Option<Vec<SavedType>>,
    /// Types of the values that the block pushes.
    results: Vec<SavedType>,
}

/// Modifies the function so that it can be suspended and resumed. See the documentation of the module.
/// `validator` must be the validator of this function, and `type_index` the index of its type.
fn make_suspendable(
    context: &Context<'_>,
    rewriter: &mut ProgramRewriter<'_>,
    validator: &mut wasmparser::FuncValidator<wasmparser::ValidatorResources>,
    body: &wasmparser::FunctionBody<'_>,
    type_index: usize,
) -> Result<wasm_encoder::Function, Error> {
    let func_type = context.func_types[type_index]
        .as_ref()
        .unwrap_or_else(|| unreachable!());

    let operators = body
        .get_operators_reader()
        .map_err(Error::InvalidWasm)?
        .into_iter_with_offsets()
        .collect::<Result<Vec<_>, _>>()
        .map_err(Error::InvalidWasm)?;

    // Find the items. The code that can't be reached is ignored, as the types of the values on the
    // operand stack aren't known there. It is later removed.
    // Items of the function at index 0, then of the block, loop, or branch of an `if` that starts at
    // each operator.
    let mut items = Vec::new();
    items.resize_with(operators.len() + 1, Vec::<Item>::new);
    let mut is_reachable = vec![true; operators.len()];
    {
        // For each block, its index in `items`, the operator that starts it, and its first site if any.
        let mut blocks = vec![(0, 0, None)];
        // If the current code can't be reached, contains the number of blocks started since then.
        let mut unreachable_depth = None::<u32>;
        let mut next_site = 1;
        for (index, (operator, _)) in operators.iter().enumerate() {
            let is_block_start = matches!(
                operator,
                wasmparser::Operator::Block { .. }
                    | wasmparser::Operator::Loop { .. }
                    | wasmparser::Operator::If { .. }
                    | wasmparser::Operator::TryTable { .. }
            );
            if let Some(depth) = &mut unreachable_depth {
                match operator {
                    wasmparser::Operator::End | wasmparser::Operator::Else if *depth == 0 => {
                        unreachable_depth = None;
                    }
                    wasmparser::Operator::End => {
                        *depth -= 1;
                        is_reachable[index] = false;
                        continue;
                    }
                    // This block isn't counted in `depth`.
                    wasmparser::Operator::Try { .. } => {
                        return Err(Error::UnsupportedThreadedFunction);
                    }
                    _ => {
                        *depth += u32::from(is_block_start);
                        is_reachable[index] = false;
                        continue;
                    }
                }
            }

            let is_site = match operator {
                wasmparser::Operator::Call { function_index } => {
                    context.can_suspend[to_usize(*function_index)]
                }
                wasmparser::Operator::CallIndirect { type_index, .. } => {
                    context.type_can_suspend[to_usize(*type_index)]
                }
                wasmparser::Operator::MemoryAtomicWait32 { .. }
                | wasmparser::Operator::MemoryAtomicWait64 { .. } => true,
                wasmparser::Operator::Br { .. }
                | wasmparser::Operator::BrTable { .. }
                | wasmparser::Operator::Return
                | wasmparser::Operator::Throw { .. }
                | wasmparser::Operator::ThrowRef
                | wasmparser::Operator::Unreachable => {
                    unreachable_depth = Some(0);
                    false
                }
                wasmparser::Operator::Else => {
                    let Some((body, ..)) = blocks.last_mut() else {
                        unreachable!()
                    };
                    *body = index + 1;
                    false
                }
                wasmparser::Operator::End => {
                    let Some((_, start, first_site)) = blocks.pop() else {
                        unreachable!()
                    };
                    if let (Some(first_site), Some((parent, _, parent_first_site))) =
                        (first_site, blocks.last_mut())
                    {
                        items[*parent].push(Item {
                            operator: start,
                            first_site,
                        });
                        parent_first_site.get_or_insert(first_site);
                    }
                    false
                }
                // Instructions that contain labels or that call functions, and that the code below
                // doesn't support.
                wasmparser::Operator::Try { .. }
                | wasmparser::Operator::Rethrow { .. }
                | wasmparser::Operator::ReturnCall { .. }
                | wasmparser::Operator::ReturnCallIndirect { .. }
                | wasmparser::Operator::CallRef { .. }
                | wasmparser::Operator::ReturnCallRef { .. }
                | wasmparser::Operator::BrOnNull { .. }
                | wasmparser::Operator::BrOnNonNull { .. }
                | wasmparser::Operator::BrOnCast { .. }
                | wasmparser::Operator::BrOnCastFail { .. } => {
                    return Err(Error::UnsupportedThreadedFunction);
                }
                _ => false,
            };
            if is_block_start {
                blocks.push((index + 1, index, None));
            }
            if is_site {
                let Some((body, _, first_site)) = blocks.last_mut() else {
                    unreachable!()
                };
                items[*body].push(Item {
                    operator: index,
                    first_site: next_site,
                });
                first_site.get_or_insert(next_site);
                next_site += 1;
            }
        }
    }

    // Local variables of the original function.
    let mut locals = Vec::new();
    for ty in func_type.params() {
        locals.push(SavedType::from_wasm(*ty)?);
    }
    for local in body.get_locals_reader().map_err(Error::InvalidWasm)? {
        let (count, ty) = local.map_err(Error::InvalidWasm)?;
        for _ in 0..count {
            locals.push(SavedType::from_wasm(ty)?);
        }
    }
    let mut reader = body.get_binary_reader();
    validator
        .read_locals(&mut reader)
        .map_err(Error::InvalidWasm)?;
    let resume_point = to_u32(locals.len());
    locals.push(SavedType::I32);

    // Translate the body.
    let mut output = Output {
        code: Vec::new(),
        locals,
        stack_locals: alloc::collections::BTreeMap::new(),
        resume_point,
        // Labels of the function and of `$unwind`.
        num_labels: 2,
    };
    let mut blocks = Vec::<Block>::new();
    let mut first_site = 1;
    for (index, (operator, offset)) in operators.into_iter().enumerate() {
        // Start of the function.
        if index == 0 {
            let function_items = core::mem::take(&mut items[0]);
            output.write_dispatch(&function_items);
            blocks.push(Block {
                label: 0,
                items: function_items.into_iter(),
                height: 0,
                below: None,
                results: Vec::new(),
            });
        }

        if !is_reachable[index] {
            validator
                .op(offset, &operator)
                .map_err(Error::InvalidWasm)?;
            continue;
        }

        let num_blocks = blocks.len();
        let Some(block) = blocks.last_mut() else {
            unreachable!()
        };

        // Types of the values that the block has pushed on the operand stack, if the operator is an item.
        let mut item_stack = None;
        if block
            .items
            .as_slice()
            .first()
            .is_some_and(|item| item.operator == index)
        {
            block.items.next();
            let mut stack_height = to_usize(validator.operand_stack_height());
            if matches!(operator, wasmparser::Operator::If { .. }) {
                stack_height -= 1;
            }
            let stack = (block.height..stack_height)
                .map(|height| {
                    // The type is always known in code that can be reached.
                    let ty = validator
                        .get_operand_type(to_usize(validator.operand_stack_height()) - 1 - height)
                        .flatten()
                        .unwrap_or_else(|| unreachable!());
                    SavedType::from_wasm(ty)
                })
                .collect::<Result<Vec<_>, _>>()?;
            if matches!(operator, wasmparser::Operator::If { .. }) {
                output.write_stack_to_locals(usize::MAX - num_blocks, &[SavedType::I32]);
            }
            output.write_stack_to_locals(block.height, &stack);
            wasm_encoder::InstructionSink::new(&mut output.code).end();
            output.num_labels -= 1;
            item_stack = Some(stack);
        }
        let block_height = block.height;

        // Parameters and results of the operator, if it starts a block.
        let block_type = match operator {
            wasmparser::Operator::Block { blockty }
            | wasmparser::Operator::Loop { blockty }
            | wasmparser::Operator::If { blockty } => Some(blockty),
            wasmparser::Operator::TryTable { ref try_table } => Some(try_table.ty),
            _ => None,
        };
        if let Some(block_type) = block_type {
            let (params, results) = match block_type {
                wasmparser::BlockType::Empty => (&[][..], &[][..]),
                wasmparser::BlockType::Type(ref ty) => (&[][..], core::slice::from_ref(ty)),
                wasmparser::BlockType::FuncType(ty) => {
                    let ty = context.func_types[to_usize(ty)]
                        .as_ref()
                        .unwrap_or_else(|| unreachable!());
                    (ty.params(), ty.results())
                }
            };
            let below = if let Some(mut stack) = item_stack {
                let block_params = stack.split_off(stack.len() - params.len());
                output.write_stack_from_locals(block_height + stack.len(), &block_params);
                if matches!(operator, wasmparser::Operator::If { .. }) {
                    output.write_stack_from_locals(usize::MAX - num_blocks, &[SavedType::I32]);
                }
                Some(stack)
            } else {
                None
            };
            // Blocks that don't contain any item can use types that can't be saved.
            let results = if below.is_some() {
                results
                    .iter()
                    .map(|ty| SavedType::from_wasm(*ty))
                    .collect::<Result<Vec<_>, _>>()?
            } else {
                Vec::new()
            };
            validator
                .op(offset, &operator)
                .map_err(Error::InvalidWasm)?;
            let mut instruction = rewriter.instruction(operator).map_err(Error::Reencode)?;
            if let wasm_encoder::Instruction::TryTable(_, catches) = &mut instruction {
                // The labels are relative to the parent of the `try_table`.
                for catch in catches.to_mut() {
                    let (wasm_encoder::Catch::One { label, .. }
                    | wasm_encoder::Catch::OneRef { label, .. }
                    | wasm_encoder::Catch::All { label }
                    | wasm_encoder::Catch::AllRef { label }) = catch;
                    *label = output_label(&blocks, output.num_labels, *label);
                }
            }
            instruction.encode(&mut output.code);
            let label = output.num_labels;
            output.num_labels += 1;
            let height = to_usize(validator.operand_stack_height()) - params.len();
            let block_items = core::mem::take(&mut items[index + 1]);
            output.write_block_start(&block_items, height, params)?;
            blocks.push(Block {
                label,
                items: block_items.into_iter(),
                height,
                below,
                results,
            });
            continue;
        }

        if let Some(mut stack) = item_stack {
            // The operator is a site.
            let (num_params, results) = match operator {
                wasmparser::Operator::Call { function_index } => {
                    let ty = context.func_types
                        [to_usize(context.functions_types_indices[to_usize(function_index)])]
                    .as_ref()
                    .unwrap_or_else(|| unreachable!());
                    (ty.params().len(), ty.results())
                }
                wasmparser::Operator::CallIndirect { type_index, .. } => {
                    let ty = context.func_types[to_usize(type_index)]
                        .as_ref()
                        .unwrap_or_else(|| unreachable!());
                    // The index within the table is an additional parameter.
                    (ty.params().len() + 1, ty.results())
                }
                wasmparser::Operator::MemoryAtomicWait32 { .. }
                | wasmparser::Operator::MemoryAtomicWait64 { .. } => {
                    (3, &[wasmparser::ValType::I32][..])
                }
                _ => unreachable!(),
            };
            validator
                .op(offset, &operator)
                .map_err(Error::InvalidWasm)?;

            wasm_encoder::InstructionSink::new(&mut output.code)
                .i32_const(0)
                .local_set(output.resume_point);
            let params = stack.split_off(stack.len() - num_params);
            output.write_stack_from_locals(block_height + stack.len(), &params);
            let mut instructions = wasm_encoder::InstructionSink::new(&mut output.code);
            match operator {
                wasmparser::Operator::MemoryAtomicWait32 { memarg } => {
                    instructions
                        .i32_const(offset_to_i32(memarg.offset))
                        .call(context.wait32_function);
                }
                wasmparser::Operator::MemoryAtomicWait64 { memarg } => {
                    instructions
                        .i32_const(offset_to_i32(memarg.offset))
                        .call(context.wait64_function);
                }
                operator => {
                    rewriter
                        .instruction(operator)
                        .map_err(Error::Reencode)?
                        .encode(&mut output.code);
                }
            }
            wasm_encoder::InstructionSink::new(&mut output.code)
                .global_get(context.state_global)
                .if_(wasm_encoder::BlockType::Empty)
                .i32_const(first_site)
                .local_set(output.resume_point)
                // The label of `$unwind` is 1, and the `if` has added a label.
                .br(output.num_labels - 1)
                .end();
            first_site += 1;

            // Put back the rest of the operand stack, below the results.
            if !stack.is_empty() {
                let results = results
                    .iter()
                    .map(|ty| SavedType::from_wasm(*ty))
                    .collect::<Result<Vec<_>, _>>()?;
                let height = block_height + stack.len();
                output.write_stack_to_locals(height, &results);
                stack.extend(results);
                output.write_stack_from_locals(block_height, &stack);
            }
            continue;
        }

        validator
            .op(offset, &operator)
            .map_err(Error::InvalidWasm)?;
        match operator {
            wasmparser::Operator::End => {
                let Some(block) = blocks.pop() else {
                    unreachable!()
                };
                let mut instructions = wasm_encoder::InstructionSink::new(&mut output.code);
                if blocks.is_empty() {
                    instructions.return_();
                    continue;
                }
                instructions.end();
                output.num_labels -= 1;
                if let Some(mut stack) = block.below.filter(|below| !below.is_empty()) {
                    let parent_height = block.height - stack.len();
                    output.write_stack_to_locals(block.height, &block.results);
                    stack.extend(block.results);
                    output.write_stack_from_locals(parent_height, &stack);
                }
            }
            wasmparser::Operator::Else => {
                wasm_encoder::InstructionSink::new(&mut output.code).else_();
                let Some(block) = blocks.last_mut() else {
                    unreachable!()
                };
                let block_items = core::mem::take(&mut items[index + 1]);
                let params = (block.height..to_usize(validator.operand_stack_height()))
                    .rev()
                    .map(|depth| {
                        validator
                            .get_operand_type(depth - block.height)
                            .flatten()
                            .unwrap_or_else(|| unreachable!())
                    })
                    .collect::<Vec<_>>();
                output.write_block_start(&block_items, block.height, &params)?;
                block.items = block_items.into_iter();
            }
            wasmparser::Operator::Br { relative_depth } => {
                wasm_encoder::InstructionSink::new(&mut output.code).br(output_label(
                    &blocks,
                    output.num_labels,
                    relative_depth,
                ));
            }
            wasmparser::Operator::BrIf { relative_depth } => {
                wasm_encoder::InstructionSink::new(&mut output.code).br_if(output_label(
                    &blocks,
                    output.num_labels,
                    relative_depth,
                ));
            }
            wasmparser::Operator::BrTable { ref targets } => {
                let labels = targets
                    .targets()
                    .map(|target| {
                        target.map(|depth| output_label(&blocks, output.num_labels, depth))
                    })
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(Error::InvalidWasm)?;
                wasm_encoder::InstructionSink::new(&mut output.code).br_table(
                    labels,
                    output_label(&blocks, output.num_labels, targets.default()),
                );
            }
            wasmparser::Operator::MemoryAtomicNotify { memarg } => {
                wasm_encoder::InstructionSink::new(&mut output.code)
                    .i32_const(offset_to_i32(memarg.offset))
                    .call(context.notify_function);
            }
            operator => {
                rewriter
                    .instruction(operator)
                    .map_err(Error::Reencode)?
                    .encode(&mut output.code);
            }
        }
    }

    // Now that all the local variables are known, generate the code around the body.
    // TODO: only save the local variables that are still needed, as this makes the functions larger and
    // the programs longer to compile
    let exceptions = context.exceptions.as_ref();
    let frame_size = output
        .locals
        .iter()
        .map(|ty| ty.size(exceptions))
        .sum::<u32>();
    let mut function = wasm_encoder::Function::new_with_locals_types(
        output
            .locals
            .iter()
            .skip(func_type.params().len())
            .map(|ty| ty.to_wasm()),
    );
    let mut instructions = function.instructions();
    instructions
        .block(wasm_encoder::BlockType::Empty)
        .global_get(context.state_global)
        .if_(wasm_encoder::BlockType::Empty)
        .global_get(context.save_global)
        .i32_const(frame_size.cast_signed())
        .i32_sub()
        .global_set(context.save_global);
    let mut offset = 0;
    for (local, ty) in (0..).zip(&output.locals) {
        instructions.global_get(context.save_global);
        ty.load(exceptions, &mut instructions, offset);
        instructions.local_set(local);
        offset += u64::from(ty.size(exceptions));
    }
    instructions.end();
    function.raw(output.code);
    let mut instructions = function.instructions();
    instructions
        .end()
        // The limit is 0 if it is at 4 GiB, in which case the subtraction still works.
        .global_get(context.save_limit_global)
        .global_get(context.save_global)
        .i32_sub()
        .i32_const(frame_size.cast_signed())
        .i32_lt_u()
        .if_(wasm_encoder::BlockType::Empty)
        .unreachable()
        .end();
    let mut offset = 0;
    for (local, ty) in (0..).zip(&output.locals) {
        instructions
            .global_get(context.save_global)
            .local_get(local);
        ty.store(exceptions, &mut instructions, offset);
        offset += u64::from(ty.size(exceptions));
    }
    instructions
        .global_get(context.save_global)
        .i32_const(frame_size.cast_signed())
        .i32_add()
        .global_set(context.save_global);
    for ty in func_type.results() {
        SavedType::from_wasm(*ty)?.dummy(&mut instructions);
    }
    instructions.end();
    Ok(function)
}

/// Converts the relative depth of a label of the original function to the one in the output.
fn output_label(blocks: &[Block], num_labels: u32, depth: u32) -> u32 {
    num_labels - 1 - blocks[blocks.len() - 1 - to_usize(depth)].label
}

/// Body of a function being generated by [`make_suspendable`].
struct Output {
    /// Instructions generated so far.
    code: Vec<u8>,
    /// Types of the parameters and of the other local variables of the function.
    locals: Vec<SavedType>,
    /// Local variables that hold the values of the operand stack, by height and type. The condition of
    /// an `if` uses the height `usize::MAX` minus the number of blocks that contain the `if`.
    stack_locals: alloc::collections::BTreeMap<(usize, SavedType), u32>,
    /// Local variable that contains the resume point.
    resume_point: u32,
    /// Number of labels that exist at the end of `code`.
    num_labels: u32,
}

impl Output {
    /// Appends the start of a block that contains the given items, right after the instruction that
    /// starts it. `height` is the height of the operand stack below the parameters of the block, and
    /// `params` the types of these parameters.
    fn write_block_start(
        &mut self,
        items: &[Item],
        height: usize,
        params: &[wasmparser::ValType],
    ) -> Result<(), Error> {
        if items.is_empty() {
            return Ok(());
        }
        // The parameters can't be accessed from within the blocks that `write_dispatch` starts.
        let params = params
            .iter()
            .map(|ty| SavedType::from_wasm(*ty))
            .collect::<Result<Vec<_>, _>>()?;
        self.write_stack_to_locals(height, &params);
        self.write_dispatch(items);
        self.write_stack_from_locals(height, &params);
        Ok(())
    }

    /// Appends the start of one block per item, then a jump to the end of the one that corresponds to
    /// the item to resume, if any. The first item is after the end of the innermost block.
    fn write_dispatch(&mut self, items: &[Item]) {
        let Some(last) = to_u32(items.len()).checked_sub(1) else {
            return;
        };
        let mut instructions = wasm_encoder::InstructionSink::new(&mut self.code);
        for _ in items {
            instructions.block(wasm_encoder::BlockType::Empty);
        }
        self.num_labels += last + 1;
        instructions.local_get(self.resume_point);
        if last == 0 {
            instructions.br_if(0);
            return;
        }
        instructions.if_(wasm_encoder::BlockType::Empty);
        for (label, next_item) in (1..).zip(&items[1..]) {
            instructions
                .local_get(self.resume_point)
                .i32_const(next_item.first_site.cast_signed())
                .i32_lt_u()
                .br_if(label);
        }
        instructions.br(last + 1).end();
    }

    /// Appends instructions that pop the values with the given types, ordered from bottom to top, and
    /// write them to local variables. `height` is the height of the operand stack below them.
    fn write_stack_to_locals(&mut self, height: usize, types: &[SavedType]) {
        for (n, ty) in types.iter().enumerate().rev() {
            let local = *self
                .stack_locals
                .entry((height + n, *ty))
                .or_insert_with(|| {
                    self.locals.push(*ty);
                    to_u32(self.locals.len()) - 1
                });
            wasm_encoder::InstructionSink::new(&mut self.code).local_set(local);
        }
    }

    /// Opposite of [`Output::write_stack_to_locals`].
    fn write_stack_from_locals(&mut self, height: usize, types: &[SavedType]) {
        for (n, ty) in types.iter().enumerate() {
            let local = *self
                .stack_locals
                .entry((height + n, *ty))
                .or_insert_with(|| {
                    self.locals.push(*ty);
                    to_u32(self.locals.len()) - 1
                });
            wasm_encoder::InstructionSink::new(&mut self.code).local_get(local);
        }
    }
}

/// Converts an index of a valid Wasm module.
fn to_usize(index: u32) -> usize {
    // The module contains at least this number of elements, and is in memory.
    usize::try_from(index).unwrap_or_else(|_| unreachable!())
}

/// Converts a range of bytes of a Wasm module that is in memory.
fn to_usize_range(range: core::ops::Range<u64>) -> core::ops::Range<usize> {
    let [start, end] =
        [range.start, range.end].map(|n| usize::try_from(n).unwrap_or_else(|_| unreachable!()));
    start..end
}

/// Converts a number of elements of a valid Wasm module.
fn to_u32(len: usize) -> u32 {
    // The validator limits the number of elements to way below `u32::MAX`.
    u32::try_from(len).unwrap_or_else(|_| unreachable!())
}

/// Converts the offset of an instruction that accesses a 32-bit memory.
fn offset_to_i32(offset: u64) -> i32 {
    // Checked by the validator.
    u32::try_from(offset)
        .unwrap_or_else(|_| unreachable!())
        .cast_signed()
}

/// Implementation of [`Reencode`] for the content of the scheduler.
struct SchedulerRewriter {
    /// For each function index of the scheduler, the index in the output.
    function_indices: Vec<u32>,
    /// Index in the output of the first type of the scheduler.
    first_type: u32,
    /// Index in the output of the first global defined by the scheduler.
    first_global: u32,
    /// Value of the global imported by the scheduler.
    base: u32,
}

impl Reencode for SchedulerRewriter {
    type Error = Infallible;

    fn function_index(&mut self, func: u32) -> Result<u32, reencode::Error> {
        Ok(self.function_indices[to_usize(func)])
    }

    fn type_index(&mut self, ty: u32) -> Result<u32, reencode::Error> {
        Ok(self.first_type + ty)
    }

    fn global_index(&mut self, global: u32) -> Result<u32, reencode::Error> {
        // The global with the index 0 is replaced with a constant.
        Ok(self.first_global + global - 1)
    }

    fn instruction<'a>(
        &mut self,
        arg: wasmparser::Operator<'a>,
    ) -> Result<wasm_encoder::Instruction<'a>, reencode::Error> {
        if let wasmparser::Operator::GlobalGet { global_index: 0 } = arg {
            return Ok(wasm_encoder::Instruction::I32Const(self.base.cast_signed()));
        }
        reencode::utils::instruction(self, arg)
    }
}

/// Implementation of [`Reencode`] that adds the scheduler to the module.
struct ProgramRewriter<'a> {
    /// For each function index of the module, the index in the output.
    function_indices: Vec<u32>,
    /// What to do with each function imported by the module.
    function_imports: &'a [FunctionImport<'a>],
    /// Function imports to add after the ones of the module, as Wasm module name, name, and type
    /// index.
    added_imports: Vec<(alloc::string::String, &'a str, u32)>,
    /// Types of the functions to add after the ones of the module.
    added_functions: Vec<u32>,
    /// Parameters and results of the types to add after the ones of the scheduler.
    generated_types: Vec<(Vec<wasm_encoder::ValType>, Vec<wasm_encoder::ValType>)>,
    /// Number of generated functions.
    num_generated_functions: usize,
    /// See [`SchedulerRewriter`].
    scheduler: SchedulerRewriter,
    /// Types of the scheduler, to add after the ones of the module.
    scheduler_types: wasmparser::TypeSectionReader<'a>,
    /// Globals of the scheduler, to add after the ones of the module.
    scheduler_globals: wasmparser::GlobalSectionReader<'a>,
    /// Functions of the scheduler.
    scheduler_code: wasmparser::CodeSectionReader<'a>,
    /// Index in the output of the function to export under the name `main`.
    main_function: u32,
    /// Bodies of the functions of the module, followed with the generated functions. The functions
    /// of the scheduler must be inserted in between.
    code: Vec<wasm_encoder::Function>,
    /// `true` if the global section of the output has been written.
    globals_emitted: bool,
}

impl Reencode for ProgramRewriter<'_> {
    type Error = Infallible;

    fn function_index(&mut self, func: u32) -> Result<u32, reencode::Error> {
        Ok(self.function_indices[to_usize(func)])
    }

    fn memory_type(
        &mut self,
        memory_ty: wasmparser::MemoryType,
    ) -> Result<wasm_encoder::MemoryType, reencode::Error> {
        let mut memory_ty = reencode::utils::memory_type(self, memory_ty);
        // The scheduler needs one page, and 19 pages for the main thread.
        memory_ty.minimum += 20;
        memory_ty.maximum = memory_ty.maximum.map(|maximum| (maximum + 20).min(65536));
        Ok(memory_ty)
    }

    fn parse_type_section(
        &mut self,
        types: &mut wasm_encoder::TypeSection,
        section: wasmparser::TypeSectionReader<'_>,
    ) -> Result<(), reencode::Error> {
        reencode::utils::parse_type_section(self, types, section)?;
        self.scheduler
            .parse_type_section(types, self.scheduler_types.clone())?;
        for (params, results) in &self.generated_types {
            types
                .ty()
                .function(params.iter().copied(), results.iter().copied());
        }
        Ok(())
    }

    fn parse_import_section(
        &mut self,
        imports: &mut wasm_encoder::ImportSection,
        section: wasmparser::ImportSectionReader<'_>,
    ) -> Result<(), reencode::Error> {
        let mut function_imports = self.function_imports.iter();
        for import in section.into_imports() {
            let import = import?;
            if matches!(
                import.ty,
                wasmparser::TypeRef::Func(_) | wasmparser::TypeRef::FuncExact(_)
            ) && !matches!(function_imports.next(), Some(FunctionImport::Kept))
            {
                continue;
            }
            self.parse_import(imports, import)?;
        }
        for (module, name, type_index) in &self.added_imports {
            imports.import(
                module,
                name,
                wasm_encoder::EntityType::Function(*type_index),
            );
        }
        Ok(())
    }

    fn parse_function_section(
        &mut self,
        functions: &mut wasm_encoder::FunctionSection,
        section: wasmparser::FunctionSectionReader<'_>,
    ) -> Result<(), reencode::Error> {
        reencode::utils::parse_function_section(self, functions, section)?;
        for type_index in &self.added_functions {
            functions.function(*type_index);
        }
        Ok(())
    }

    fn parse_global_section(
        &mut self,
        globals: &mut wasm_encoder::GlobalSection,
        section: wasmparser::GlobalSectionReader<'_>,
    ) -> Result<(), reencode::Error> {
        reencode::utils::parse_global_section(self, globals, section)?;
        self.scheduler
            .parse_global_section(globals, self.scheduler_globals.clone())?;
        self.globals_emitted = true;
        Ok(())
    }

    fn parse_export_section(
        &mut self,
        exports: &mut wasm_encoder::ExportSection,
        section: wasmparser::ExportSectionReader<'_>,
    ) -> Result<(), reencode::Error> {
        reencode::utils::parse_export_section(self, exports, section)?;
        exports.export("main", wasm_encoder::ExportKind::Func, self.main_function);
        Ok(())
    }

    fn parse_code_section(
        &mut self,
        code: &mut wasm_encoder::CodeSection,
        _section: wasmparser::CodeSectionReader<'_>,
    ) -> Result<(), reencode::Error> {
        let (program, generated) = self
            .code
            .split_at(self.code.len() - self.num_generated_functions);
        for function in program {
            code.function(function);
        }
        self.scheduler
            .parse_code_section(code, self.scheduler_code.clone())?;
        for function in generated {
            code.function(function);
        }
        Ok(())
    }

    fn parse_custom_name_subsection(
        &mut self,
        names: &mut wasm_encoder::NameSection,
        section: wasmparser::Name<'_>,
    ) -> Result<(), reencode::Error> {
        // Modified functions have more labels than the original ones.
        if matches!(section, wasmparser::Name::Label(_)) {
            return Ok(());
        }
        parse_name_subsection(self, names, section)
    }

    fn intersperse_section_hook(
        &mut self,
        module: &mut wasm_encoder::Module,
        _after: Option<wasm_encoder::SectionId>,
        before: Option<wasm_encoder::SectionId>,
    ) -> Result<(), reencode::Error> {
        // The export section always exists. All the other sections that are modified always exist as
        // well, except for the global section.
        if before == Some(wasm_encoder::SectionId::Export) && !self.globals_emitted {
            let mut globals = wasm_encoder::GlobalSection::new();
            self.scheduler
                .parse_global_section(&mut globals, self.scheduler_globals.clone())?;
            module.section(&globals);
            self.globals_emitted = true;
        }
        Ok(())
    }
}
