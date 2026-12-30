// Copyright 2026  Pierre Krieger

//! Creates threads with the standard library, and reports the outcome through the `test` interface.
//!
//! Must be compiled for the `wasm32-wasip1-threads` target.

use std::{
    sync::{Barrier, Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};

interface_bindings::interface_bindings!("../../interfaces/test.cddl");

fn main() {
    // All the threads sleep at the same time, even if there are fewer CPU cores.
    let started = Instant::now();
    let sums = Mutex::new(Vec::new());
    thread::scope(|scope| {
        for index in 0..8u32 {
            let sums = &sums;
            scope.spawn(move || {
                thread::sleep(Duration::from_millis(200));
                let sum = (0..=index * 1000).sum::<u32>();
                sums.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push((index, sum));
                report(
                    1 + index,
                    &format!("threads-test: hello from thread {index}"),
                );
            });
        }
    });
    let mut sums = sums.into_inner().unwrap_or_else(|err| err.into_inner());
    sums.sort_unstable();
    let is_correct = sums
        .into_iter()
        .eq((0..8u32).map(|index| (index, index * 1000 * (index * 1000 + 1) / 2)));
    report(
        1,
        &format!(
            "threads-test: 8 threads that sleep for 200 ms have ended after {} ms, results {}",
            started.elapsed().as_millis(),
            if is_correct { "correct" } else { "incorrect" }
        ),
    );

    // Threads that all wait for each other, which requires all of them to be in progress at once.
    let started = Instant::now();
    let barrier = Barrier::new(64);
    let num_leaders = thread::scope(|scope| {
        let threads = (0..64)
            .map(|_| scope.spawn(|| (0..10).filter(|_| barrier.wait().is_leader()).count()))
            .collect::<Vec<_>>();
        threads
            .into_iter()
            .map(|thread| thread.join().unwrap_or(0))
            .sum::<usize>()
    });
    report(
        1,
        &format!(
            "threads-test: 64 threads have waited 10 times for each other in {} ms, {}",
            started.elapsed().as_millis(),
            if num_leaders == 10 {
                "success"
            } else {
                "failure"
            }
        ),
    );

    // Exchange many messages with a thread, in order to repeatedly make both threads wait.
    let started = Instant::now();
    let (to_thread, from_main) = mpsc::channel::<u32>();
    let (to_main, from_thread) = mpsc::channel::<u32>();
    let thread = thread::spawn(move || {
        for value in from_main {
            if to_main.send(value + 1).is_err() {
                return;
            }
        }
    });
    let mut value = 0;
    while value < 1000 {
        if to_thread.send(value).is_err() {
            break;
        }
        let Ok(response) = from_thread.recv() else {
            break;
        };
        value = response;
    }
    drop(to_thread);
    let is_success = thread.join().is_ok();
    report(
        1,
        &format!(
            "threads-test: exchanged {value} messages with a thread in {} ms, {}",
            started.elapsed().as_millis(),
            if is_success { "success" } else { "failure" }
        ),
    );
}

/// Sends a message on the `test` interface and waits for the response. `id` is the identifier of the
/// request, and must be different for each thread.
fn report(id: u32, message: &str) {
    test::emit_hello_request_with_id(id, &test::HelloRequest(message));
    // Nothing can be done if the message can't be reported.
    let _ = kernel_bindings::next_response(id);
}
