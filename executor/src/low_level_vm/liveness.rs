//! Finds which locals of a Wasm function are still needed after each call.

use alloc::{collections::BTreeMap, vec, vec::Vec};
use wasmparser::{FunctionBody, Operator};

/// Set of locals. The local of index `n` is in the set if the bit `n % 64` of the element `n / 64` is
/// set.
#[derive(Clone)]
pub struct LocalsSet(Vec<u64>);

impl LocalsSet {
    /// Returns `true` if the local with the given index is in the set.
    #[inline]
    pub fn contains(&self, local: usize) -> bool {
        self.0[local / 64] & (1 << (local % 64)) != 0
    }
}

/// Part of an [`Operator`] that is relevant for the analysis.
enum Event {
    /// Reads a local.
    Get(usize),
    /// Overwrites a local.
    Set(usize),
    /// Might suspend the execution. Contains the index of the operator in the function.
    Suspend(usize),
    Block,
    Loop,
    If,
    /// Contains the index of the operator in the function.
    TryTable(usize),
    Else,
    End,
    /// End of a `try_table`.
    EndTryTable {
        /// Labels of the `catch` clauses, relative to the parent of the `try_table`.
        labels: Vec<u32>,
        /// `true` if one of the clauses catches all the exceptions.
        catches_all: bool,
    },
    /// Throws an exception.
    Throw,
    /// Always jumps to one of the given relative depths.
    Branch(Vec<u32>),
    /// Jumps to the given relative depth or continues.
    BranchIf(u32),
    /// Leaves the function.
    Exit,
}

/// Control construct that contains the event being analyzed.
struct Construct {
    /// Locals that are needed when jumping to this construct.
    at_branch: Vec<u64>,
    /// Locals that are needed after the end of the construct.
    at_end: Vec<u64>,
    /// Locals that are needed at the start of the `else` branch, if there is one.
    at_else: Option<Vec<u64>>,
    /// Locals that are needed when an exception is thrown from within the construct.
    at_throw: Vec<u64>,
}

/// For each operator of the function that calls a function or that the host implements, returns the
/// locals whose value might be read afterwards before being overwritten, including if the function
/// that is called throws an exception. For each `try_table`, returns the locals whose value might be read
/// after an exception has been thrown from within it. Indexed by the index of the operator in the
/// function.
///
/// `num_locals` is the total number of locals, including the parameters. The function must be valid.
pub fn live_locals_after_calls(
    body: &FunctionBody,
    num_locals: usize,
) -> Result<BTreeMap<usize, LocalsSet>, wasmparser::BinaryReaderError> {
    fn to_usize(n: u32) -> usize {
        usize::try_from(n).unwrap_or_else(|_| unreachable!())
    }

    let empty = vec![0u64; num_locals.div_ceil(64)];
    // Locals that are needed at the start of each loop, indexed by the position of the end of the
    // loop in `events`.
    let mut loops = BTreeMap::<usize, Vec<u64>>::new();
    // For each construct that contains the operator being read, whether it is a loop, and the event to
    // generate at its end. Starts with the function itself.
    let mut ends = vec![(false, Event::End)];

    let mut events = Vec::new();
    let mut reader = body.get_operators_reader()?;
    let mut op_idx = 0;
    while !reader.eof() {
        match reader.read()? {
            Operator::LocalGet { local_index } => events.push(Event::Get(to_usize(local_index))),
            Operator::LocalSet { local_index } | Operator::LocalTee { local_index } => {
                events.push(Event::Set(to_usize(local_index)));
            }
            Operator::Call { .. }
            | Operator::CallIndirect { .. }
            | Operator::MemoryGrow { .. }
            | Operator::MemoryAtomicNotify { .. }
            | Operator::MemoryAtomicWait32 { .. }
            | Operator::MemoryAtomicWait64 { .. } => events.push(Event::Suspend(op_idx)),
            Operator::Block { .. } => {
                ends.push((false, Event::End));
                events.push(Event::Block);
            }
            Operator::Loop { .. } => {
                ends.push((true, Event::End));
                events.push(Event::Loop);
            }
            Operator::If { .. } => {
                ends.push((false, Event::End));
                events.push(Event::If);
            }
            Operator::TryTable { try_table } => {
                let mut labels = Vec::new();
                let mut catches_all = false;
                for catch in try_table.catches {
                    match catch {
                        wasmparser::Catch::One { label, .. }
                        | wasmparser::Catch::OneRef { label, .. } => labels.push(label),
                        wasmparser::Catch::All { label } | wasmparser::Catch::AllRef { label } => {
                            labels.push(label);
                            catches_all = true;
                        }
                    }
                }
                ends.push((
                    false,
                    Event::EndTryTable {
                        labels,
                        catches_all,
                    },
                ));
                events.push(Event::TryTable(op_idx));
            }
            Operator::Throw { .. } => events.push(Event::Throw),
            Operator::ThrowRef => {
                // The exception is loaded by the host before being thrown.
                events.push(Event::Suspend(op_idx));
                events.push(Event::Throw);
            }
            Operator::Else => events.push(Event::Else),
            Operator::End => {
                let (is_loop, event) = ends.pop().unwrap_or_else(|| unreachable!());
                if is_loop {
                    loops.insert(events.len(), empty.clone());
                }
                events.push(event);
            }
            Operator::Br { relative_depth } => {
                events.push(Event::Branch(vec![relative_depth]));
            }
            Operator::BrIf { relative_depth } => events.push(Event::BranchIf(relative_depth)),
            Operator::BrTable { targets } => {
                let mut depths = targets.targets().collect::<Result<Vec<_>, _>>()?;
                depths.push(targets.default());
                depths.sort_unstable();
                depths.dedup();
                events.push(Event::Branch(depths));
            }
            Operator::Return | Operator::Unreachable => events.push(Event::Exit),
            _ => {}
        }
        op_idx += 1;
    }

    // The events are analyzed from the last to the first, but the start of a loop must be known in
    // order to analyze its content. The analysis is thus repeated until the content of `loops` no
    // longer changes. It only ever grows, and this consequently always finishes.
    let mut output = BTreeMap::new();
    loop {
        let mut changed = false;
        let mut live = empty.clone();
        // Outermost first. Alongside with each construct is the position of its end in `events`.
        let mut constructs = Vec::<(usize, Construct)>::new();
        for (position, event) in events.iter().enumerate().rev() {
            match event {
                Event::Get(local) => live[local / 64] |= 1 << (local % 64),
                Event::Set(local) => live[local / 64] &= !(1 << (local % 64)),
                Event::Suspend(op_idx) => {
                    // Not all of these operators can throw, but the locals that are needed are
                    // simply overestimated.
                    if let Some((_, construct)) = constructs.last() {
                        for (live, at_throw) in live.iter_mut().zip(&construct.at_throw) {
                            *live |= *at_throw;
                        }
                    }
                    output.insert(*op_idx, LocalsSet(live.clone()));
                }
                Event::End => constructs.push((
                    position,
                    Construct {
                        at_branch: loops.get(&position).unwrap_or(&live).clone(),
                        at_end: live.clone(),
                        at_else: None,
                        at_throw: constructs
                            .last()
                            .map_or(&empty, |(_, parent)| &parent.at_throw)
                            .clone(),
                    },
                )),
                Event::EndTryTable {
                    labels,
                    catches_all,
                } => {
                    // The function itself is always a parent.
                    let (_, parent) = constructs.last().unwrap_or_else(|| unreachable!());
                    let mut at_throw = if *catches_all {
                        empty.clone()
                    } else {
                        parent.at_throw.clone()
                    };
                    for label in labels {
                        let (_, target) = &constructs[constructs.len() - 1 - to_usize(*label)];
                        for (at_throw, target) in at_throw.iter_mut().zip(&target.at_branch) {
                            *at_throw |= *target;
                        }
                    }
                    constructs.push((
                        position,
                        Construct {
                            at_branch: live.clone(),
                            at_end: live.clone(),
                            at_else: None,
                            at_throw,
                        },
                    ));
                }
                Event::TryTable(op_idx) => {
                    let (_, construct) = constructs.pop().unwrap_or_else(|| unreachable!());
                    output.insert(*op_idx, LocalsSet(construct.at_throw));
                }
                Event::Throw => {
                    // The function itself always contains the event.
                    let (_, construct) = constructs.last().unwrap_or_else(|| unreachable!());
                    live.clone_from(&construct.at_throw);
                }
                Event::Else => {
                    let (_, construct) = constructs.last_mut().unwrap_or_else(|| unreachable!());
                    construct.at_else =
                        Some(core::mem::replace(&mut live, construct.at_end.clone()));
                }
                Event::Block => {
                    constructs.pop();
                }
                Event::If => {
                    let (_, construct) = constructs.pop().unwrap_or_else(|| unreachable!());
                    // Without an `else`, the execution jumps to the end.
                    let other = construct.at_else.unwrap_or(construct.at_end);
                    for (live, other) in live.iter_mut().zip(other) {
                        *live |= other;
                    }
                }
                Event::Loop => {
                    let (end, _) = constructs.pop().unwrap_or_else(|| unreachable!());
                    let start = loops.get_mut(&end).unwrap_or_else(|| unreachable!());
                    for (start, live) in start.iter_mut().zip(&live) {
                        changed |= *live & !*start != 0;
                        *start |= *live;
                    }
                }
                Event::Branch(depths) => {
                    live.fill(0);
                    for depth in depths {
                        let (_, target) = &constructs[constructs.len() - 1 - to_usize(*depth)];
                        for (live, target) in live.iter_mut().zip(&target.at_branch) {
                            *live |= *target;
                        }
                    }
                }
                Event::BranchIf(depth) => {
                    let (_, target) = &constructs[constructs.len() - 1 - to_usize(*depth)];
                    for (live, target) in live.iter_mut().zip(&target.at_branch) {
                        *live |= *target;
                    }
                }
                Event::Exit => live.fill(0),
            }
        }
        if !changed {
            return Ok(output);
        }
    }
}
