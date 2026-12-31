//! Finds which locals of a Wasm function are still needed after each call.

use alloc::{collections::BTreeMap, vec, vec::Vec};
use wasmparser::{FunctionBody, Operator};

/// Set of locals. The local of index `n` is in the set if the bit `n % 64` of the element `n / 64` is
/// set.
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
    Else,
    End,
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
}

/// For each operator of the function that calls a function or that the host implements, returns the
/// locals whose value might be read afterwards before being overwritten. Indexed by the index of the
/// operator in the function.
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
    // For each construct that contains the operator being read, `true` if it is a loop. Starts with
    // the function itself.
    let mut is_loop = vec![false];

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
                is_loop.push(false);
                events.push(Event::Block);
            }
            Operator::Loop { .. } => {
                is_loop.push(true);
                events.push(Event::Loop);
            }
            Operator::If { .. } => {
                is_loop.push(false);
                events.push(Event::If);
            }
            Operator::Else => events.push(Event::Else),
            Operator::End => {
                if is_loop.pop().unwrap_or_else(|| unreachable!()) {
                    loops.insert(events.len(), empty.clone());
                }
                events.push(Event::End);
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
                    output.insert(*op_idx, LocalsSet(live.clone()));
                }
                Event::End => constructs.push((
                    position,
                    Construct {
                        at_branch: loops.get(&position).unwrap_or(&live).clone(),
                        at_end: live.clone(),
                        at_else: None,
                    },
                )),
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
