#![cfg(test)]

use super::{
    Builder, CompilationBuffers, CompiledFunction, Error, Instance, Module, Reloc, RelocTarget,
    RunOutcome, Trap, Value,
};
use crate::test_alloc_mmap::Mmap;

#[test]
fn random_operations() {
    let wasm = wat_to_wasm::wat_to_wasm!(
        r#"
        (module
          (type $i_i (func (param i32) (result i32)))
          (import "env" "triple" (func $triple (type $i_i)))
          (memory 1 10)
          (table 6 funcref)
          ;; The last element of the table is null.
          (elem (i32.const 0) $fib $triple $sum_with_host $two $infinite)

          (func $fib (export "fib") (type $i_i)
            (if (result i32) (i32.lt_u (local.get 0) (i32.const 2))
              (then (local.get 0))
              (else (i32.add
                (call $fib (i32.sub (local.get 0) (i32.const 1)))
                (call $fib (i32.sub (local.get 0) (i32.const 2)))))))

          ;; Returns `n * (n + 1) + 3 * 1000`. Recurses `n` times through `call_indirect`,
          ;; with values on the operand stack and in locals across each call, then calls the
          ;; import through `call_indirect`.
          (func $sum_with_host (export "sum_with_host") (param i32) (result i32) (local i64)
            (local.set 1 (i64.extend_i32_u (local.get 0)))
            (if (result i32) (i32.eqz (local.get 0))
              (then (call_indirect (type $i_i) (i32.const 1000) (i32.const 1)))
              (else (i32.add (local.get 0)
                (i32.add
                  (call_indirect (type $i_i)
                    (i32.sub (local.get 0) (i32.const 1)) (i32.const 2))
                  (i32.wrap_i64 (local.get 1)))))))

          (func $two (param i32) (result i32 i64)
            (local.get 0) (i64.extend_i32_s (local.get 0)))
          (func (export "use_two") (param i32) (result i32)
            (call $two (local.get 0)) (i32.wrap_i64) (i32.add))

          (func (export "div_s") (param i32 i32) (result i32)
            (i32.div_s (local.get 0) (local.get 1)))
          (func (export "div_u") (param i32 i32) (result i32)
            (i32.div_u (local.get 0) (local.get 1)))
          (func (export "rem_s") (param i32 i32) (result i32)
            (i32.rem_s (local.get 0) (local.get 1)))
          (func (export "div_s64") (param i64 i64) (result i64)
            (i64.div_s (local.get 0) (local.get 1)))

          (func (export "load") (param i32) (result i32) (i32.load (local.get 0)))
          (func (export "store") (param i32 i32) (i32.store (local.get 0) (local.get 1)))
          (func (export "grow") (param i32) (result i32) (memory.grow (local.get 0)))
          (func (export "size") (result i32) (memory.size))
          (func (export "copy") (param i32 i32 i32)
            (memory.copy (local.get 0) (local.get 1) (local.get 2)))
          (func (export "fill") (param i32 i32 i32)
            (memory.fill (local.get 0) (local.get 1) (local.get 2)))

          (func (export "unreachable") (unreachable))
          (func (export "bad_sig") (result i32)
            (call_indirect (type $i_i) (i32.const 0) (i32.const 3)))
          (func (export "null") (result i32)
            (call_indirect (type $i_i) (i32.const 0) (i32.const 5)))
          (func (export "table_oob") (result i32)
            (call_indirect (type $i_i) (i32.const 0) (i32.const 6)))
          (func $infinite (export "infinite") (param i32) (result i32)
            (i32.add (i32.const 1) (call $infinite (local.get 0))))

          (func (export "triple_direct") (param i32) (result i32)
            (i32.add (i32.const 1) (call $triple (local.get 0))))

          ;; Returns the sum of `fib(i % 10)` for `i` in `0..n`.
          (func (export "loop_calls") (param i32) (result i32) (local i32 i32)
            (block $done
              (loop $l
                (br_if $done (i32.ge_u (local.get 1) (local.get 0)))
                (local.set 2 (i32.add (local.get 2)
                  (call $fib (i32.rem_u (local.get 1) (i32.const 10)))))
                (local.set 1 (i32.add (local.get 1) (i32.const 1)))
                (br $l)))
            (local.get 2))

          ;; Returns `x * 1000 + fib(y % 10) + 7 + 5 + y % 5`. Keeps values on the operand
          ;; stack, below the `if`, `loop`, and `block` constructs, across calls made within
          ;; these constructs.
          (func (export "stack_across_calls") (param i32 i32) (result i32) (local i32)
            (i32.mul (local.get 0) (i32.const 1000))
            (if (result i32) (i32.and (local.get 1) (i32.const 1))
              (then (call $fib (i32.rem_u (local.get 1) (i32.const 10))))
              (else (call $fib (i32.rem_u (local.get 1) (i32.const 10)))))
            (i32.add)
            (i32.const 7)
            (loop $l
              (if (i32.lt_u (local.get 2) (i32.rem_u (local.get 1) (i32.const 5)))
                (then
                  (drop (call $fib (local.get 2)))
                  (local.set 2 (i32.add (local.get 2) (i32.const 1)))
                  (br $l))))
            (i32.add)
            (block (result i32)
              (call $fib (i32.const 5))
              (br_if 0 (local.get 1))
              (drop)
              (i32.const 5))
            (i32.add)
            (local.get 2)
            (i32.add))
        )
        "#
    );

    // Runs the given export to completion. The import multiplies its parameter by 3, and
    // `memory.grow` is always accepted if possible.
    fn run(
        instance: &mut Instance<&Module<Mmap>, Mmap, Mmap, Mmap>,
        export: &str,
        args: &[Value],
    ) -> Result<Vec<Value>, Error> {
        let mut outcome = instance.call(export, args);
        loop {
            outcome = match outcome? {
                RunOutcome::Return(values) => return Ok(values),
                RunOutcome::ImportCall { import: 0, args } => {
                    let [Value::I32(x)] = args[..] else { panic!() };
                    instance.resume(Some(Value::I32(x.wrapping_mul(3))))
                }
                RunOutcome::ImportCall { .. } => panic!(),
                RunOutcome::AtomicWait { .. } | RunOutcome::AtomicNotify { .. } => {
                    unreachable!()
                }
                RunOutcome::MemoryGrow { delta } => {
                    let result = match instance.grow_memory(delta) {
                        Some(pages) => i32::try_from(pages).unwrap_or_else(|_| panic!()),
                        None => -1,
                    };
                    instance.resume(Some(Value::I32(result)))
                }
            };
        }
    }

    let module = Mmap::read_write_exec()
        .with_jit_write_access(|alloc| Builder::new(&wasm, alloc).build())
        .unwrap_or_else(|err| panic!("{err}"));
    // Wasm stack of 1 MiB.
    let mut stack = Vec::with_capacity_in(131_072, Mmap::read_write());
    stack.resize(131_072, 0u64);
    let mut instance = Instance::new(&module, stack.into_boxed_slice(), Mmap::read_write())
        .unwrap_or_else(|err| panic!("{err}"));

    // Expected content of the linear memory.
    let mut memory = vec![0u8; 65536];
    let fib = [
        0, 1, 1, 2, 3, 5, 8, 13, 21, 34, 55, 89, 144, 233, 377, 610, 987, 1597, 2584,
    ];

    let mut rng = 0x2545_f491_4f6c_dd1du64;
    for _ in 0..3000 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let a = u32::try_from(rng >> 32).unwrap_or_else(|_| unreachable!());
        let b = u32::try_from(rng & 0xffff_ffff).unwrap_or_else(|_| unreachable!());
        let (a_i32, b_i32) = (a.cast_signed(), b.cast_signed());

        match (rng >> 59) % 16 {
            0 => {
                let n = a % 19;
                let result = run(&mut instance, "fib", &[Value::I32(n.cast_signed())]);
                assert_eq!(
                    result.unwrap_or_else(|err| panic!("{err:?}")),
                    [Value::I32(
                        fib[usize::try_from(n).unwrap_or_else(|_| unreachable!())]
                    )]
                );
            }
            1 => {
                // Deep enough to use a large part of the Wasm stack.
                let n = i32::try_from(a % 10000).unwrap_or_else(|_| unreachable!());
                let result = run(&mut instance, "sum_with_host", &[Value::I32(n)]);
                assert_eq!(
                    result.unwrap_or_else(|err| panic!("{err:?}")),
                    [Value::I32(n * (n + 1) + 3000)]
                );
            }
            2 => {
                let result = run(&mut instance, "use_two", &[Value::I32(a_i32)]);
                assert_eq!(
                    result.unwrap_or_else(|err| panic!("{err:?}")),
                    [Value::I32(a_i32.wrapping_mul(2))]
                );
            }
            3 => {
                // Makes division by zero and overflows likely.
                let (x, y) = match b % 4 {
                    0 => (a_i32, 0),
                    1 => (i32::MIN, -1),
                    _ => (a_i32, b_i32 >> (a % 32)),
                };
                let args = [Value::I32(x), Value::I32(y)];
                let expected = match (y, x.checked_div(y)) {
                    (0, _) => Err(Trap::DivisionByZero),
                    (_, None) => Err(Trap::IntegerOverflow),
                    (_, Some(v)) => Ok(v),
                };
                match run(&mut instance, "div_s", &args) {
                    Ok(values) => assert_eq!(
                        values,
                        [Value::I32(expected.unwrap_or_else(|err| panic!("{err:?}")))]
                    ),
                    Err(Error::Trap(trap)) => assert_eq!(Err(trap), expected),
                    Err(err) => panic!("{err}"),
                }
                match run(&mut instance, "rem_s", &args) {
                    Ok(values) => assert_eq!(values, [Value::I32(x.wrapping_rem(y))]),
                    Err(Error::Trap(trap)) => {
                        assert_eq!(trap, Trap::DivisionByZero);
                        assert_eq!(y, 0);
                    }
                    Err(err) => panic!("{err}"),
                }
                match run(&mut instance, "div_u", &args) {
                    Ok(values) => assert_eq!(
                        values,
                        [Value::I32(
                            (x.cast_unsigned() / y.cast_unsigned()).cast_signed()
                        )]
                    ),
                    Err(Error::Trap(trap)) => {
                        assert_eq!(trap, Trap::DivisionByZero);
                        assert_eq!(y, 0);
                    }
                    Err(err) => panic!("{err}"),
                }
                let (x, y) = (i64::from(x) << 32, i64::from(y));
                let (x, y) = if y == -1 { (i64::MIN, y) } else { (x, y) };
                match run(&mut instance, "div_s64", &[Value::I64(x), Value::I64(y)]) {
                    Ok(values) => assert_eq!(values, [Value::I64(x / y)]),
                    Err(Error::Trap(Trap::DivisionByZero)) => assert_eq!(y, 0),
                    Err(Error::Trap(Trap::IntegerOverflow)) => {
                        assert_eq!((x, y), (i64::MIN, -1))
                    }
                    Err(err) => panic!("{err}"),
                }
            }
            4 | 5 => {
                // Address that is in bounds most of the time.
                let addr = match b % 8 {
                    0 => a,
                    _ => a % (u32::try_from(memory.len()).unwrap_or_else(|_| unreachable!()) + 8),
                };
                let addr_usize = usize::try_from(addr).unwrap_or_else(|_| unreachable!());
                let in_bounds = addr_usize
                    .checked_add(4)
                    .is_some_and(|end| end <= memory.len());
                let result = if (rng >> 59) % 16 == 4 {
                    let result = run(
                        &mut instance,
                        "store",
                        &[Value::I32(addr.cast_signed()), Value::I32(b_i32)],
                    );
                    if in_bounds {
                        memory[addr_usize..][..4].copy_from_slice(&b.to_le_bytes());
                    }
                    result.map(|values| assert!(values.is_empty()))
                } else {
                    run(&mut instance, "load", &[Value::I32(addr.cast_signed())]).map(|values| {
                        let expected = u32::from_le_bytes(
                            memory[addr_usize..][..4]
                                .try_into()
                                .unwrap_or_else(|_| unreachable!()),
                        );
                        assert_eq!(values, [Value::I32(expected.cast_signed())]);
                    })
                };
                match result {
                    Ok(()) => assert!(in_bounds),
                    Err(Error::Trap(Trap::OutOfBounds)) => assert!(!in_bounds),
                    Err(err) => panic!("{err}"),
                }
                let memory_len = u32::try_from(memory.len()).unwrap_or_else(|_| unreachable!());
                assert_eq!(
                    instance.read_memory(0, memory_len).as_deref(),
                    Some(&memory[..])
                );
                assert!(!instance.is_in_bounds(1, memory_len));
            }
            6 => {
                let delta = a % 3;
                let delta_usize = usize::try_from(delta).unwrap_or_else(|_| unreachable!());
                let pages = memory.len() / 65536;
                let expected = if pages + delta_usize <= 10 {
                    memory.resize(memory.len() + delta_usize * 65536, 0);
                    i32::try_from(pages).unwrap_or_else(|_| unreachable!())
                } else {
                    -1
                };
                let result = run(&mut instance, "grow", &[Value::I32(delta.cast_signed())]);
                assert_eq!(
                    result.unwrap_or_else(|err| panic!("{err:?}")),
                    [Value::I32(expected)]
                );
                let pages = i32::try_from(memory.len() / 65536).unwrap_or_else(|_| unreachable!());
                assert_eq!(
                    run(&mut instance, "size", &[]).unwrap_or_else(|err| panic!("{err:?}")),
                    [Value::I32(pages)]
                );
            }
            7 => {
                let (export, args, expected) = match a % 5 {
                    0 => ("unreachable", &[][..], Trap::Unreachable),
                    1 => ("bad_sig", &[][..], Trap::BadSignature),
                    2 => ("null", &[][..], Trap::IndirectCallToNull),
                    3 => ("table_oob", &[][..], Trap::TableOutOfBounds),
                    _ => ("infinite", &[Value::I32(0)][..], Trap::StackOverflow),
                };
                match run(&mut instance, export, args) {
                    Err(Error::Trap(trap)) => assert_eq!(trap, expected),
                    Err(err) => panic!("{err}"),
                    Ok(values) => panic!("{values:?}"),
                }
                assert!(matches!(instance.resume(None), Err(Error::NotSuspended)));
            }
            8 => {
                // The execution is either resumed or discarded by the next call.
                match instance
                    .call("triple_direct", &[Value::I32(a_i32)])
                    .unwrap_or_else(|err| panic!("{err:?}"))
                {
                    RunOutcome::ImportCall { import: 0, args } => {
                        assert_eq!(&args[..], [Value::I32(a_i32)]);
                    }
                    outcome => panic!("{outcome:?}"),
                }
                if b % 2 == 0 {
                    let result = instance
                        .resume(Some(Value::I32(b_i32)))
                        .unwrap_or_else(|err| panic!("{err:?}"));
                    assert_eq!(
                        result,
                        RunOutcome::Return(vec![Value::I32(b_i32.wrapping_add(1))])
                    );
                }
            }
            9 | 10 => {
                // Ranges that are in bounds most of the time, and that often overlap.
                let mem_len = u32::try_from(memory.len()).unwrap_or_else(|_| unreachable!());
                let dst = a % (mem_len + 8);
                let len = match b % 16 {
                    0 => b >> 4,
                    _ => (b >> 4) % 300,
                };
                let src = (dst + (b >> 12) % 64).saturating_sub(32);
                let fill = (b >> 18) % 2 == 0;
                let byte = (b >> 24).cast_signed();
                let (export, second) = if fill {
                    ("fill", byte)
                } else {
                    ("copy", src.cast_signed())
                };
                let result = run(
                    &mut instance,
                    export,
                    &[
                        Value::I32(dst.cast_signed()),
                        Value::I32(second),
                        Value::I32(len.cast_signed()),
                    ],
                );
                let [dst, src, len] =
                    [dst, src, len].map(|n| usize::try_from(n).unwrap_or_else(|_| unreachable!()));
                let in_bounds = dst + len <= memory.len() && (fill || src + len <= memory.len());
                match result {
                    Ok(values) => {
                        assert!(in_bounds);
                        assert!(values.is_empty());
                        if fill {
                            memory[dst..][..len]
                                .fill(u8::try_from(b >> 24).unwrap_or_else(|_| unreachable!()));
                        } else {
                            memory.copy_within(src..src + len, dst);
                        }
                    }
                    Err(Error::Trap(Trap::OutOfBounds)) => assert!(!in_bounds),
                    Err(err) => panic!("{err}"),
                }
                let memory_len = u32::try_from(memory.len()).unwrap_or_else(|_| unreachable!());
                assert_eq!(
                    instance.read_memory(0, memory_len).as_deref(),
                    Some(&memory[..])
                );
                assert!(!instance.is_in_bounds(1, memory_len));
            }
            11 => {
                let expected = a_i32
                    .wrapping_mul(1000)
                    .wrapping_add(fib[usize::try_from(b % 10).unwrap_or_else(|_| unreachable!())])
                    .wrapping_add(7 + 5)
                    .wrapping_add((b % 5).cast_signed());
                let result = run(
                    &mut instance,
                    "stack_across_calls",
                    &[Value::I32(a_i32), Value::I32(b_i32)],
                );
                assert_eq!(
                    result.unwrap_or_else(|err| panic!("{err:?}")),
                    [Value::I32(expected)]
                );
            }
            _ => {
                let n = a % 200;
                let expected = (0..n)
                    .map(|i| fib[usize::try_from(i % 10).unwrap_or_else(|_| unreachable!())])
                    .sum::<i32>();
                let result = run(&mut instance, "loop_calls", &[Value::I32(n.cast_signed())]);
                assert_eq!(
                    result.unwrap_or_else(|err| panic!("{err:?}")),
                    [Value::I32(expected)]
                );
            }
        }
    }
}

#[test]
fn random_float_operations() {
    let wasm = wat_to_wasm::wat_to_wasm!(
        r#"
        (module
          (import "env" "fhost" (func $fhost (param f32 f64) (result f64)))
          (memory 1)
          (global $g (mut f64) (f64.const 1.5))
          (global $h f32 (f32.const -0.25))

          (func (export "f32.add") (param f32 f32) (result f32) (f32.add (local.get 0) (local.get 1)))
          (func (export "f32.sub") (param f32 f32) (result f32) (f32.sub (local.get 0) (local.get 1)))
          (func (export "f32.mul") (param f32 f32) (result f32) (f32.mul (local.get 0) (local.get 1)))
          (func (export "f32.div") (param f32 f32) (result f32) (f32.div (local.get 0) (local.get 1)))
          (func (export "f32.min") (param f32 f32) (result f32) (f32.min (local.get 0) (local.get 1)))
          (func (export "f32.max") (param f32 f32) (result f32) (f32.max (local.get 0) (local.get 1)))
          (func (export "f32.copysign") (param f32 f32) (result f32) (f32.copysign (local.get 0) (local.get 1)))
          (func (export "f32.abs") (param f32) (result f32) (f32.abs (local.get 0)))
          (func (export "f32.neg") (param f32) (result f32) (f32.neg (local.get 0)))
          (func (export "f32.ceil") (param f32) (result f32) (f32.ceil (local.get 0)))
          (func (export "f32.floor") (param f32) (result f32) (f32.floor (local.get 0)))
          (func (export "f32.trunc") (param f32) (result f32) (f32.trunc (local.get 0)))
          (func (export "f32.nearest") (param f32) (result f32) (f32.nearest (local.get 0)))
          (func (export "f32.sqrt") (param f32) (result f32) (f32.sqrt (local.get 0)))
          (func (export "f32.eq") (param f32 f32) (result i32) (f32.eq (local.get 0) (local.get 1)))
          (func (export "f32.ne") (param f32 f32) (result i32) (f32.ne (local.get 0) (local.get 1)))
          (func (export "f32.lt") (param f32 f32) (result i32) (f32.lt (local.get 0) (local.get 1)))
          (func (export "f32.gt") (param f32 f32) (result i32) (f32.gt (local.get 0) (local.get 1)))
          (func (export "f32.le") (param f32 f32) (result i32) (f32.le (local.get 0) (local.get 1)))
          (func (export "f32.ge") (param f32 f32) (result i32) (f32.ge (local.get 0) (local.get 1)))

          (func (export "f64.add") (param f64 f64) (result f64) (f64.add (local.get 0) (local.get 1)))
          (func (export "f64.sub") (param f64 f64) (result f64) (f64.sub (local.get 0) (local.get 1)))
          (func (export "f64.mul") (param f64 f64) (result f64) (f64.mul (local.get 0) (local.get 1)))
          (func (export "f64.div") (param f64 f64) (result f64) (f64.div (local.get 0) (local.get 1)))
          (func (export "f64.min") (param f64 f64) (result f64) (f64.min (local.get 0) (local.get 1)))
          (func (export "f64.max") (param f64 f64) (result f64) (f64.max (local.get 0) (local.get 1)))
          (func (export "f64.copysign") (param f64 f64) (result f64) (f64.copysign (local.get 0) (local.get 1)))
          (func (export "f64.abs") (param f64) (result f64) (f64.abs (local.get 0)))
          (func (export "f64.neg") (param f64) (result f64) (f64.neg (local.get 0)))
          (func (export "f64.ceil") (param f64) (result f64) (f64.ceil (local.get 0)))
          (func (export "f64.floor") (param f64) (result f64) (f64.floor (local.get 0)))
          (func (export "f64.trunc") (param f64) (result f64) (f64.trunc (local.get 0)))
          (func (export "f64.nearest") (param f64) (result f64) (f64.nearest (local.get 0)))
          (func (export "f64.sqrt") (param f64) (result f64) (f64.sqrt (local.get 0)))
          (func (export "f64.eq") (param f64 f64) (result i32) (f64.eq (local.get 0) (local.get 1)))
          (func (export "f64.ne") (param f64 f64) (result i32) (f64.ne (local.get 0) (local.get 1)))
          (func (export "f64.lt") (param f64 f64) (result i32) (f64.lt (local.get 0) (local.get 1)))
          (func (export "f64.gt") (param f64 f64) (result i32) (f64.gt (local.get 0) (local.get 1)))
          (func (export "f64.le") (param f64 f64) (result i32) (f64.le (local.get 0) (local.get 1)))
          (func (export "f64.ge") (param f64 f64) (result i32) (f64.ge (local.get 0) (local.get 1)))

          (func (export "i32.trunc_f32_s") (param f32) (result i32) (i32.trunc_f32_s (local.get 0)))
          (func (export "i32.trunc_f32_u") (param f32) (result i32) (i32.trunc_f32_u (local.get 0)))
          (func (export "i32.trunc_f64_s") (param f64) (result i32) (i32.trunc_f64_s (local.get 0)))
          (func (export "i32.trunc_f64_u") (param f64) (result i32) (i32.trunc_f64_u (local.get 0)))
          (func (export "i64.trunc_f32_s") (param f32) (result i64) (i64.trunc_f32_s (local.get 0)))
          (func (export "i64.trunc_f32_u") (param f32) (result i64) (i64.trunc_f32_u (local.get 0)))
          (func (export "i64.trunc_f64_s") (param f64) (result i64) (i64.trunc_f64_s (local.get 0)))
          (func (export "i64.trunc_f64_u") (param f64) (result i64) (i64.trunc_f64_u (local.get 0)))
          (func (export "i32.trunc_sat_f32_s") (param f32) (result i32) (i32.trunc_sat_f32_s (local.get 0)))
          (func (export "i32.trunc_sat_f32_u") (param f32) (result i32) (i32.trunc_sat_f32_u (local.get 0)))
          (func (export "i32.trunc_sat_f64_s") (param f64) (result i32) (i32.trunc_sat_f64_s (local.get 0)))
          (func (export "i32.trunc_sat_f64_u") (param f64) (result i32) (i32.trunc_sat_f64_u (local.get 0)))
          (func (export "i64.trunc_sat_f32_s") (param f32) (result i64) (i64.trunc_sat_f32_s (local.get 0)))
          (func (export "i64.trunc_sat_f32_u") (param f32) (result i64) (i64.trunc_sat_f32_u (local.get 0)))
          (func (export "i64.trunc_sat_f64_s") (param f64) (result i64) (i64.trunc_sat_f64_s (local.get 0)))
          (func (export "i64.trunc_sat_f64_u") (param f64) (result i64) (i64.trunc_sat_f64_u (local.get 0)))
          (func (export "f32.convert_i32_s") (param i32) (result f32) (f32.convert_i32_s (local.get 0)))
          (func (export "f32.convert_i32_u") (param i32) (result f32) (f32.convert_i32_u (local.get 0)))
          (func (export "f32.convert_i64_s") (param i64) (result f32) (f32.convert_i64_s (local.get 0)))
          (func (export "f32.convert_i64_u") (param i64) (result f32) (f32.convert_i64_u (local.get 0)))
          (func (export "f64.convert_i32_s") (param i32) (result f64) (f64.convert_i32_s (local.get 0)))
          (func (export "f64.convert_i32_u") (param i32) (result f64) (f64.convert_i32_u (local.get 0)))
          (func (export "f64.convert_i64_s") (param i64) (result f64) (f64.convert_i64_s (local.get 0)))
          (func (export "f64.convert_i64_u") (param i64) (result f64) (f64.convert_i64_u (local.get 0)))
          (func (export "f32.demote_f64") (param f64) (result f32) (f32.demote_f64 (local.get 0)))
          (func (export "f64.promote_f32") (param f32) (result f64) (f64.promote_f32 (local.get 0)))
          (func (export "i32.reinterpret_f32") (param f32) (result i32) (i32.reinterpret_f32 (local.get 0)))
          (func (export "i64.reinterpret_f64") (param f64) (result i64) (i64.reinterpret_f64 (local.get 0)))
          (func (export "f32.reinterpret_i32") (param i32) (result f32) (f32.reinterpret_i32 (local.get 0)))
          (func (export "f64.reinterpret_i64") (param i64) (result f64) (f64.reinterpret_i64 (local.get 0)))

          (func $scale (param f64) (result f64) (f64.mul (local.get 0) (global.get $g)))
          ;; Returns `(x + y * 1.5 + 0.0 - 0.25) * 2.0 + (x + y)`, or 0.0 if `y` is NaN, with floats in locals, on the
          ;; operand stack, in the linear memory and in globals across calls to a Wasm function
          ;; and to the import, which adds its parameters.
          (func (export "across_calls") (param f32 f64) (result f64) (local f32 f64)
            (local.set 2 (local.get 0))
            (f64.store (i32.const 8) (local.get 1))
            (f32.store (i32.const 4) (global.get $h))
            (f64.add
              (f64.promote_f32 (local.get 2))
              (call $scale (f64.load (i32.const 8))))
            (f64.add (local.get 3))
            (f64.add (f64.promote_f32 (f32.load (i32.const 4))))
            (global.set $g (f64.const 2.0))
            (call $scale)
            (global.set $g (f64.const 1.5))
            (call $fhost (local.get 2) (local.get 1))
            (f64.add)
            ;; Returns 0.0 if `y` is NaN.
            (select (f64.const 0.0) (f64.eq (local.get 1) (local.get 1)))
            (local.tee 3))
        )
        "#
    );

    // Runs the given export to completion. The import adds its two parameters.
    fn run(
        instance: &mut Instance<&Module<Mmap>, Mmap, Mmap, Mmap>,
        export: &str,
        args: &[Value],
    ) -> Result<Vec<Value>, Error> {
        let mut outcome = instance.call(export, args);
        loop {
            outcome = match outcome? {
                RunOutcome::Return(values) => return Ok(values),
                RunOutcome::ImportCall { import: 0, args } => {
                    let [Value::F32(x), Value::F64(y)] = args[..] else {
                        panic!()
                    };
                    let sum = f64::from(f32::from_bits(x)) + f64::from_bits(y);
                    instance.resume(Some(Value::F64(sum.to_bits())))
                }
                outcome => panic!("{outcome:?}"),
            };
        }
    }

    // Returns an interesting `f32` most of the time, or random bits.
    fn pick_f32(rng: u64) -> f32 {
        let special = [
            0.0,
            -0.0,
            1.0,
            -1.0,
            0.5,
            -0.5,
            1.5,
            2.5,
            -2.5,
            -0.999,
            f32::INFINITY,
            f32::NEG_INFINITY,
            f32::NAN,
            -f32::NAN,
            f32::from_bits(0x7fa0_0001),
            f32::MIN_POSITIVE,
            f32::from_bits(1),
            f32::MAX,
            f32::MIN,
            2147483648.0,
            2147483520.0,
            -2147483648.0,
            -2147483904.0,
            4294967296.0,
            4294967040.0,
            9223372036854775808.0,
            9223371487098961920.0,
            -9223372036854775808.0,
            -9223373136366403584.0,
            18446744073709551616.0,
            18446742974197923840.0,
        ];
        let idx = usize::try_from(rng % 64).unwrap_or_else(|_| unreachable!());
        match special.get(idx) {
            Some(v) => *v,
            None if rng % 3 == 0 => {
                f32::from_bits(u32::try_from(rng >> 32).unwrap_or_else(|_| unreachable!()))
            }
            // Value with a small exponent, likely to be in the range of the integer types.
            None => {
                let bits = u32::try_from(rng >> 32).unwrap_or_else(|_| unreachable!());
                f32::from_bits((bits & 0x807f_ffff) | ((0x70 + (bits >> 24) % 0x30) << 23))
            }
        }
    }

    // Returns an interesting `f64` most of the time, or random bits.
    fn pick_f64(rng: u64) -> f64 {
        let special = [
            0.0,
            -0.0,
            1.0,
            -1.0,
            0.5,
            -0.5,
            1.5,
            2.5,
            -2.5,
            -0.999,
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::NAN,
            -f64::NAN,
            f64::from_bits(0x7ff4_0000_0000_0001),
            f64::MIN_POSITIVE,
            f64::from_bits(1),
            f64::MAX,
            f64::MIN,
            2147483648.0,
            2147483647.9,
            -2147483648.9,
            -2147483649.0,
            4294967296.0,
            4294967295.9,
            9223372036854775808.0,
            9223372036854774784.0,
            -9223372036854775808.0,
            -9223372036854777856.0,
            18446744073709551616.0,
            18446744073709549568.0,
            1e300,
            3.4028235677973366e38,
        ];
        let idx = usize::try_from(rng % 64).unwrap_or_else(|_| unreachable!());
        match special.get(idx) {
            Some(v) => *v,
            None if rng % 3 == 0 => f64::from_bits(rng.rotate_left(17)),
            // Value with a small exponent, likely to be in the range of the integer types.
            None => {
                let bits = rng.rotate_left(17);
                f64::from_bits(
                    (bits & 0x800f_ffff_ffff_ffff) | ((0x3f0 + (bits >> 52) % 0x50) << 52),
                )
            }
        }
    }

    // Wasm's `min` if `is_min`, or `max`, which propagate NaNs and order `-0.0` before `0.0`.
    fn wasm_min_max_f64(a: f64, b: f64, is_min: bool) -> f64 {
        if a.is_nan() || b.is_nan() {
            f64::NAN
        } else if a == b {
            // Only differs from `a` if they are zeroes of different signs.
            if a.is_sign_negative() == is_min { a } else { b }
        } else if (a < b) == is_min {
            a
        } else {
            b
        }
    }

    let module = Mmap::read_write_exec()
        .with_jit_write_access(|alloc| Builder::new(&wasm, alloc).build())
        .unwrap_or_else(|err| panic!("{err}"));
    // Wasm stack of 1 MiB.
    let mut stack = Vec::with_capacity_in(131_072, Mmap::read_write());
    stack.resize(131_072, 0u64);
    let mut instance = Instance::new(&module, stack.into_boxed_slice(), Mmap::read_write())
        .unwrap_or_else(|err| panic!("{err}"));

    let ops = [
        "add",
        "sub",
        "mul",
        "div",
        "min",
        "max",
        "copysign",
        "abs",
        "neg",
        "ceil",
        "floor",
        "trunc",
        "nearest",
        "sqrt",
        "eq",
        "ne",
        "lt",
        "gt",
        "le",
        "ge",
        "trunc_s",
        "trunc_u",
        "trunc_sat_s",
        "trunc_sat_u",
        "convert_s",
        "convert_u",
        "demote_promote",
        "reinterpret",
        "across_calls",
    ];

    let mut rng = 0x9e37_79b9_7f4a_7c15u64;
    for _ in 0..50000 {
        let mut randoms = [0u64; 4];
        for random in &mut randoms {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            *random = rng;
        }
        let op = ops[usize::try_from(randoms[0] % 29).unwrap_or_else(|_| unreachable!())];
        let is_64 = randoms[0] & (1 << 40) != 0;
        let int_is_64 = randoms[0] & (1 << 41) != 0;
        let (x32, y32) = (pick_f32(randoms[1]), pick_f32(randoms[2]));
        let (x64, y64) = (pick_f64(randoms[1]), pick_f64(randoms[2]));
        let int = if randoms[0] & (1 << 42) != 0 {
            randoms[3]
        } else {
            // Small integer, possibly negative.
            (randoms[3] % 64).wrapping_sub(32)
        };
        let int32 = u32::try_from(int & 0xffff_ffff).unwrap_or_else(|_| unreachable!());

        // Export to call, parameters, and expected result. Floating point results of
        // arithmetic instructions are only compared bit by bit if they aren't NaNs, as their
        // bits are non-deterministic.
        let (export, args, expected): (String, Vec<Value>, Result<Value, Trap>) = match op {
            "add" | "sub" | "mul" | "div" | "min" | "max" | "copysign" if is_64 => {
                let v = match op {
                    "add" => x64 + y64,
                    "sub" => x64 - y64,
                    "mul" => x64 * y64,
                    "div" => x64 / y64,
                    "min" => wasm_min_max_f64(x64, y64, true),
                    "max" => wasm_min_max_f64(x64, y64, false),
                    _ => x64.copysign(y64),
                };
                (
                    format!("f64.{op}"),
                    vec![Value::F64(x64.to_bits()), Value::F64(y64.to_bits())],
                    Ok(Value::F64(v.to_bits())),
                )
            }
            "add" | "sub" | "mul" | "div" | "min" | "max" | "copysign" => {
                let v = match op {
                    "add" => x32 + y32,
                    "sub" => x32 - y32,
                    "mul" => x32 * y32,
                    "div" => x32 / y32,
                    // Converting to `f64` and back is exact.
                    #[allow(clippy::cast_possible_truncation)]
                    "min" => wasm_min_max_f64(f64::from(x32), f64::from(y32), true) as f32,
                    #[allow(clippy::cast_possible_truncation)]
                    "max" => wasm_min_max_f64(f64::from(x32), f64::from(y32), false) as f32,
                    _ => x32.copysign(y32),
                };
                (
                    format!("f32.{op}"),
                    vec![Value::F32(x32.to_bits()), Value::F32(y32.to_bits())],
                    Ok(Value::F32(v.to_bits())),
                )
            }
            "abs" | "neg" | "ceil" | "floor" | "trunc" | "nearest" | "sqrt" if is_64 => {
                let v = match op {
                    "abs" => x64.abs(),
                    "neg" => -x64,
                    "ceil" => x64.ceil(),
                    "floor" => x64.floor(),
                    "trunc" => x64.trunc(),
                    "nearest" => x64.round_ties_even(),
                    _ => x64.sqrt(),
                };
                (
                    format!("f64.{op}"),
                    vec![Value::F64(x64.to_bits())],
                    Ok(Value::F64(v.to_bits())),
                )
            }
            "abs" | "neg" | "ceil" | "floor" | "trunc" | "nearest" | "sqrt" => {
                let v = match op {
                    "abs" => x32.abs(),
                    "neg" => -x32,
                    "ceil" => x32.ceil(),
                    "floor" => x32.floor(),
                    "trunc" => x32.trunc(),
                    "nearest" => x32.round_ties_even(),
                    _ => x32.sqrt(),
                };
                (
                    format!("f32.{op}"),
                    vec![Value::F32(x32.to_bits())],
                    Ok(Value::F32(v.to_bits())),
                )
            }
            "eq" | "ne" | "lt" | "gt" | "le" | "ge" => {
                // Makes equal operands likely.
                let (y32, y64) = if randoms[3] % 4 == 0 {
                    (x32, x64)
                } else {
                    (y32, y64)
                };
                let (wide_x, wide_y) = if is_64 {
                    (x64, y64)
                } else {
                    (f64::from(x32), f64::from(y32))
                };
                let v = match op {
                    "eq" => wide_x == wide_y,
                    "ne" => wide_x != wide_y,
                    "lt" => wide_x < wide_y,
                    "gt" => wide_x > wide_y,
                    "le" => wide_x <= wide_y,
                    _ => wide_x >= wide_y,
                };
                let args = if is_64 {
                    vec![Value::F64(x64.to_bits()), Value::F64(y64.to_bits())]
                } else {
                    vec![Value::F32(x32.to_bits()), Value::F32(y32.to_bits())]
                };
                (
                    format!("f{}.{op}", if is_64 { 64 } else { 32 }),
                    args,
                    Ok(Value::I32(i32::from(v))),
                )
            }
            "trunc_s" | "trunc_u" | "trunc_sat_s" | "trunc_sat_u" => {
                let signed = op.ends_with('s');
                let saturating = op.contains("sat");
                // Every `f32` converts exactly to `f64`.
                let wide = if is_64 { x64 } else { f64::from(x32) };
                let (min, max_excl) = match (int_is_64, signed) {
                    (false, true) => (-2147483648.0, 2147483648.0),
                    (false, false) => (0.0, 4294967296.0),
                    (true, true) => (-9223372036854775808.0, 9223372036854775808.0),
                    (true, false) => (0.0, 18446744073709551616.0),
                };
                // Rust's `as` saturates and converts NaNs to 0, like the saturating Wasm
                // conversions.
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let v = match (int_is_64, signed) {
                    (false, true) => Value::I32(wide as i32),
                    (false, false) => Value::I32((wide as u32).cast_signed()),
                    (true, true) => Value::I64(wide as i64),
                    (true, false) => Value::I64((wide as u64).cast_signed()),
                };
                let expected = if saturating {
                    Ok(v)
                } else if wide.is_nan() {
                    Err(Trap::InvalidConversionToInteger)
                } else if wide.trunc() < min || wide.trunc() >= max_excl {
                    Err(Trap::IntegerOverflow)
                } else {
                    Ok(v)
                };
                let export = format!(
                    "i{}.trunc_{}f{}_{}",
                    if int_is_64 { 64 } else { 32 },
                    if saturating { "sat_" } else { "" },
                    if is_64 { 64 } else { 32 },
                    if signed { 's' } else { 'u' },
                );
                let arg = if is_64 {
                    Value::F64(x64.to_bits())
                } else {
                    Value::F32(x32.to_bits())
                };
                (export, vec![arg], expected)
            }
            "convert_s" | "convert_u" => {
                let signed = op.ends_with('s');
                // Rust's `as` rounds to the nearest, ties to even, like Wasm.
                #[allow(clippy::cast_precision_loss)]
                let v = match (is_64, int_is_64, signed) {
                    (false, false, true) => Value::F32((int32.cast_signed() as f32).to_bits()),
                    (false, false, false) => Value::F32((int32 as f32).to_bits()),
                    (false, true, true) => Value::F32((int.cast_signed() as f32).to_bits()),
                    (false, true, false) => Value::F32((int as f32).to_bits()),
                    (true, false, true) => Value::F64(f64::from(int32.cast_signed()).to_bits()),
                    (true, false, false) => Value::F64(f64::from(int32).to_bits()),
                    (true, true, true) => Value::F64((int.cast_signed() as f64).to_bits()),
                    (true, true, false) => Value::F64((int as f64).to_bits()),
                };
                let arg = if int_is_64 {
                    Value::I64(int.cast_signed())
                } else {
                    Value::I32(int32.cast_signed())
                };
                let export = format!(
                    "f{}.convert_i{}_{}",
                    if is_64 { 64 } else { 32 },
                    if int_is_64 { 64 } else { 32 },
                    if signed { 's' } else { 'u' },
                );
                (export, vec![arg], Ok(v))
            }
            "demote_promote" if is_64 => {
                #[allow(clippy::cast_possible_truncation)]
                let v = x64 as f32;
                (
                    String::from("f32.demote_f64"),
                    vec![Value::F64(x64.to_bits())],
                    Ok(Value::F32(v.to_bits())),
                )
            }
            "demote_promote" => (
                String::from("f64.promote_f32"),
                vec![Value::F32(x32.to_bits())],
                Ok(Value::F64(f64::from(x32).to_bits())),
            ),
            "reinterpret" => match (is_64, int_is_64) {
                (false, false) => (
                    String::from("i32.reinterpret_f32"),
                    vec![Value::F32(x32.to_bits())],
                    Ok(Value::I32(x32.to_bits().cast_signed())),
                ),
                (true, false) => (
                    String::from("i64.reinterpret_f64"),
                    vec![Value::F64(x64.to_bits())],
                    Ok(Value::I64(x64.to_bits().cast_signed())),
                ),
                (false, true) => (
                    String::from("f32.reinterpret_i32"),
                    vec![Value::I32(int32.cast_signed())],
                    Ok(Value::F32(int32)),
                ),
                (true, true) => (
                    String::from("f64.reinterpret_i64"),
                    vec![Value::I64(int.cast_signed())],
                    Ok(Value::F64(int)),
                ),
            },
            _ => {
                let x = f64::from(x32);
                let first = (x + y64 * 1.5 + 0.0 + -0.25) * 2.0;
                let v = if y64.is_nan() { 0.0 } else { first + (x + y64) };
                (
                    String::from("across_calls"),
                    vec![Value::F32(x32.to_bits()), Value::F64(y64.to_bits())],
                    Ok(Value::F64(v.to_bits())),
                )
            }
        };

        // Instructions that never modify the bits of NaNs.
        let exact = matches!(op, "abs" | "neg" | "copysign" | "reinterpret");
        match (run(&mut instance, &export, &args), expected) {
            (Ok(values), Ok(expected)) => {
                let [value] = values[..] else {
                    panic!("{export} {args:?} {values:?}")
                };
                let matches = match (value, expected) {
                    (Value::F32(a), Value::F32(b)) if !exact => {
                        a == b || (f32::from_bits(a).is_nan() && f32::from_bits(b).is_nan())
                    }
                    (Value::F64(a), Value::F64(b)) if !exact => {
                        a == b || (f64::from_bits(a).is_nan() && f64::from_bits(b).is_nan())
                    }
                    _ => value == expected,
                };
                assert!(
                    matches,
                    "{export} {args:?}: got {value:?}, expected {expected:?}"
                );
            }
            (Err(Error::Trap(trap)), Err(expected)) => {
                assert_eq!(trap, expected, "{export} {args:?}")
            }
            (result, expected) => {
                panic!("{export} {args:?}: got {result:?}, expected {expected:?}")
            }
        }
    }
}

/// Executes random atomic instructions from multiple threads that share their memory, one
/// instruction at a time, and compares the outcome with a simple model. Also checks that these
/// instructions work the same way on a memory that isn't shared, except for the waits.
#[test]
fn random_atomic_operations() {
    // All the functions take an address, an operand, and the replacement value of `cmpxchg`.
    let mut wasm = wat_to_wasm::wat_to_wasm!(
        r#"
        (module
          (memory 1 5 shared)
          (global $calls (mut i32) (i32.const 0))
          (data (i32.const 65532) "abcd")

          (func (export "i32.atomic.load8_u") (param i32 i64 i64) (result i64)
            (i64.extend_i32_u (i32.atomic.load8_u offset=16 (local.get 0))))
          (func (export "i32.atomic.store8") (param i32 i64 i64) (result i64)
            (i32.atomic.store8 offset=16 (local.get 0) (i32.wrap_i64 (local.get 1))) (i64.const 0))
          (func (export "i32.atomic.rmw8.add_u") (param i32 i64 i64) (result i64)
            (i64.extend_i32_u (i32.atomic.rmw8.add_u offset=16 (local.get 0) (i32.wrap_i64 (local.get 1)))))
          (func (export "i32.atomic.rmw8.sub_u") (param i32 i64 i64) (result i64)
            (i64.extend_i32_u (i32.atomic.rmw8.sub_u offset=16 (local.get 0) (i32.wrap_i64 (local.get 1)))))
          (func (export "i32.atomic.rmw8.and_u") (param i32 i64 i64) (result i64)
            (i64.extend_i32_u (i32.atomic.rmw8.and_u offset=16 (local.get 0) (i32.wrap_i64 (local.get 1)))))
          (func (export "i32.atomic.rmw8.or_u") (param i32 i64 i64) (result i64)
            (i64.extend_i32_u (i32.atomic.rmw8.or_u offset=16 (local.get 0) (i32.wrap_i64 (local.get 1)))))
          (func (export "i32.atomic.rmw8.xor_u") (param i32 i64 i64) (result i64)
            (i64.extend_i32_u (i32.atomic.rmw8.xor_u offset=16 (local.get 0) (i32.wrap_i64 (local.get 1)))))
          (func (export "i32.atomic.rmw8.xchg_u") (param i32 i64 i64) (result i64)
            (i64.extend_i32_u (i32.atomic.rmw8.xchg_u offset=16 (local.get 0) (i32.wrap_i64 (local.get 1)))))
          (func (export "i32.atomic.rmw8.cmpxchg_u") (param i32 i64 i64) (result i64)
            (i64.extend_i32_u (i32.atomic.rmw8.cmpxchg_u offset=16 (local.get 0) (i32.wrap_i64 (local.get 1)) (i32.wrap_i64 (local.get 2)))))
          (func (export "i32.atomic.load16_u") (param i32 i64 i64) (result i64)
            (i64.extend_i32_u (i32.atomic.load16_u offset=16 (local.get 0))))
          (func (export "i32.atomic.store16") (param i32 i64 i64) (result i64)
            (i32.atomic.store16 offset=16 (local.get 0) (i32.wrap_i64 (local.get 1))) (i64.const 0))
          (func (export "i32.atomic.rmw16.add_u") (param i32 i64 i64) (result i64)
            (i64.extend_i32_u (i32.atomic.rmw16.add_u offset=16 (local.get 0) (i32.wrap_i64 (local.get 1)))))
          (func (export "i32.atomic.rmw16.sub_u") (param i32 i64 i64) (result i64)
            (i64.extend_i32_u (i32.atomic.rmw16.sub_u offset=16 (local.get 0) (i32.wrap_i64 (local.get 1)))))
          (func (export "i32.atomic.rmw16.and_u") (param i32 i64 i64) (result i64)
            (i64.extend_i32_u (i32.atomic.rmw16.and_u offset=16 (local.get 0) (i32.wrap_i64 (local.get 1)))))
          (func (export "i32.atomic.rmw16.or_u") (param i32 i64 i64) (result i64)
            (i64.extend_i32_u (i32.atomic.rmw16.or_u offset=16 (local.get 0) (i32.wrap_i64 (local.get 1)))))
          (func (export "i32.atomic.rmw16.xor_u") (param i32 i64 i64) (result i64)
            (i64.extend_i32_u (i32.atomic.rmw16.xor_u offset=16 (local.get 0) (i32.wrap_i64 (local.get 1)))))
          (func (export "i32.atomic.rmw16.xchg_u") (param i32 i64 i64) (result i64)
            (i64.extend_i32_u (i32.atomic.rmw16.xchg_u offset=16 (local.get 0) (i32.wrap_i64 (local.get 1)))))
          (func (export "i32.atomic.rmw16.cmpxchg_u") (param i32 i64 i64) (result i64)
            (i64.extend_i32_u (i32.atomic.rmw16.cmpxchg_u offset=16 (local.get 0) (i32.wrap_i64 (local.get 1)) (i32.wrap_i64 (local.get 2)))))
          (func (export "i32.atomic.load") (param i32 i64 i64) (result i64)
            (i64.extend_i32_u (i32.atomic.load offset=16 (local.get 0))))
          (func (export "i32.atomic.store") (param i32 i64 i64) (result i64)
            (i32.atomic.store offset=16 (local.get 0) (i32.wrap_i64 (local.get 1))) (i64.const 0))
          (func (export "i32.atomic.rmw.add") (param i32 i64 i64) (result i64)
            (i64.extend_i32_u (i32.atomic.rmw.add offset=16 (local.get 0) (i32.wrap_i64 (local.get 1)))))
          (func (export "i32.atomic.rmw.sub") (param i32 i64 i64) (result i64)
            (i64.extend_i32_u (i32.atomic.rmw.sub offset=16 (local.get 0) (i32.wrap_i64 (local.get 1)))))
          (func (export "i32.atomic.rmw.and") (param i32 i64 i64) (result i64)
            (i64.extend_i32_u (i32.atomic.rmw.and offset=16 (local.get 0) (i32.wrap_i64 (local.get 1)))))
          (func (export "i32.atomic.rmw.or") (param i32 i64 i64) (result i64)
            (i64.extend_i32_u (i32.atomic.rmw.or offset=16 (local.get 0) (i32.wrap_i64 (local.get 1)))))
          (func (export "i32.atomic.rmw.xor") (param i32 i64 i64) (result i64)
            (i64.extend_i32_u (i32.atomic.rmw.xor offset=16 (local.get 0) (i32.wrap_i64 (local.get 1)))))
          (func (export "i32.atomic.rmw.xchg") (param i32 i64 i64) (result i64)
            (i64.extend_i32_u (i32.atomic.rmw.xchg offset=16 (local.get 0) (i32.wrap_i64 (local.get 1)))))
          (func (export "i32.atomic.rmw.cmpxchg") (param i32 i64 i64) (result i64)
            (i64.extend_i32_u (i32.atomic.rmw.cmpxchg offset=16 (local.get 0) (i32.wrap_i64 (local.get 1)) (i32.wrap_i64 (local.get 2)))))
          (func (export "i64.atomic.load8_u") (param i32 i64 i64) (result i64)
            (i64.atomic.load8_u offset=16 (local.get 0)))
          (func (export "i64.atomic.store8") (param i32 i64 i64) (result i64)
            (i64.atomic.store8 offset=16 (local.get 0) (local.get 1)) (i64.const 0))
          (func (export "i64.atomic.rmw8.add_u") (param i32 i64 i64) (result i64)
            (i64.atomic.rmw8.add_u offset=16 (local.get 0) (local.get 1)))
          (func (export "i64.atomic.rmw8.sub_u") (param i32 i64 i64) (result i64)
            (i64.atomic.rmw8.sub_u offset=16 (local.get 0) (local.get 1)))
          (func (export "i64.atomic.rmw8.and_u") (param i32 i64 i64) (result i64)
            (i64.atomic.rmw8.and_u offset=16 (local.get 0) (local.get 1)))
          (func (export "i64.atomic.rmw8.or_u") (param i32 i64 i64) (result i64)
            (i64.atomic.rmw8.or_u offset=16 (local.get 0) (local.get 1)))
          (func (export "i64.atomic.rmw8.xor_u") (param i32 i64 i64) (result i64)
            (i64.atomic.rmw8.xor_u offset=16 (local.get 0) (local.get 1)))
          (func (export "i64.atomic.rmw8.xchg_u") (param i32 i64 i64) (result i64)
            (i64.atomic.rmw8.xchg_u offset=16 (local.get 0) (local.get 1)))
          (func (export "i64.atomic.rmw8.cmpxchg_u") (param i32 i64 i64) (result i64)
            (i64.atomic.rmw8.cmpxchg_u offset=16 (local.get 0) (local.get 1) (local.get 2)))
          (func (export "i64.atomic.load16_u") (param i32 i64 i64) (result i64)
            (i64.atomic.load16_u offset=16 (local.get 0)))
          (func (export "i64.atomic.store16") (param i32 i64 i64) (result i64)
            (i64.atomic.store16 offset=16 (local.get 0) (local.get 1)) (i64.const 0))
          (func (export "i64.atomic.rmw16.add_u") (param i32 i64 i64) (result i64)
            (i64.atomic.rmw16.add_u offset=16 (local.get 0) (local.get 1)))
          (func (export "i64.atomic.rmw16.sub_u") (param i32 i64 i64) (result i64)
            (i64.atomic.rmw16.sub_u offset=16 (local.get 0) (local.get 1)))
          (func (export "i64.atomic.rmw16.and_u") (param i32 i64 i64) (result i64)
            (i64.atomic.rmw16.and_u offset=16 (local.get 0) (local.get 1)))
          (func (export "i64.atomic.rmw16.or_u") (param i32 i64 i64) (result i64)
            (i64.atomic.rmw16.or_u offset=16 (local.get 0) (local.get 1)))
          (func (export "i64.atomic.rmw16.xor_u") (param i32 i64 i64) (result i64)
            (i64.atomic.rmw16.xor_u offset=16 (local.get 0) (local.get 1)))
          (func (export "i64.atomic.rmw16.xchg_u") (param i32 i64 i64) (result i64)
            (i64.atomic.rmw16.xchg_u offset=16 (local.get 0) (local.get 1)))
          (func (export "i64.atomic.rmw16.cmpxchg_u") (param i32 i64 i64) (result i64)
            (i64.atomic.rmw16.cmpxchg_u offset=16 (local.get 0) (local.get 1) (local.get 2)))
          (func (export "i64.atomic.load32_u") (param i32 i64 i64) (result i64)
            (i64.atomic.load32_u offset=16 (local.get 0)))
          (func (export "i64.atomic.store32") (param i32 i64 i64) (result i64)
            (i64.atomic.store32 offset=16 (local.get 0) (local.get 1)) (i64.const 0))
          (func (export "i64.atomic.rmw32.add_u") (param i32 i64 i64) (result i64)
            (i64.atomic.rmw32.add_u offset=16 (local.get 0) (local.get 1)))
          (func (export "i64.atomic.rmw32.sub_u") (param i32 i64 i64) (result i64)
            (i64.atomic.rmw32.sub_u offset=16 (local.get 0) (local.get 1)))
          (func (export "i64.atomic.rmw32.and_u") (param i32 i64 i64) (result i64)
            (i64.atomic.rmw32.and_u offset=16 (local.get 0) (local.get 1)))
          (func (export "i64.atomic.rmw32.or_u") (param i32 i64 i64) (result i64)
            (i64.atomic.rmw32.or_u offset=16 (local.get 0) (local.get 1)))
          (func (export "i64.atomic.rmw32.xor_u") (param i32 i64 i64) (result i64)
            (i64.atomic.rmw32.xor_u offset=16 (local.get 0) (local.get 1)))
          (func (export "i64.atomic.rmw32.xchg_u") (param i32 i64 i64) (result i64)
            (i64.atomic.rmw32.xchg_u offset=16 (local.get 0) (local.get 1)))
          (func (export "i64.atomic.rmw32.cmpxchg_u") (param i32 i64 i64) (result i64)
            (i64.atomic.rmw32.cmpxchg_u offset=16 (local.get 0) (local.get 1) (local.get 2)))
          (func (export "i64.atomic.load") (param i32 i64 i64) (result i64)
            (i64.atomic.load offset=16 (local.get 0)))
          (func (export "i64.atomic.store") (param i32 i64 i64) (result i64)
            (i64.atomic.store offset=16 (local.get 0) (local.get 1)) (i64.const 0))
          (func (export "i64.atomic.rmw.add") (param i32 i64 i64) (result i64)
            (i64.atomic.rmw.add offset=16 (local.get 0) (local.get 1)))
          (func (export "i64.atomic.rmw.sub") (param i32 i64 i64) (result i64)
            (i64.atomic.rmw.sub offset=16 (local.get 0) (local.get 1)))
          (func (export "i64.atomic.rmw.and") (param i32 i64 i64) (result i64)
            (i64.atomic.rmw.and offset=16 (local.get 0) (local.get 1)))
          (func (export "i64.atomic.rmw.or") (param i32 i64 i64) (result i64)
            (i64.atomic.rmw.or offset=16 (local.get 0) (local.get 1)))
          (func (export "i64.atomic.rmw.xor") (param i32 i64 i64) (result i64)
            (i64.atomic.rmw.xor offset=16 (local.get 0) (local.get 1)))
          (func (export "i64.atomic.rmw.xchg") (param i32 i64 i64) (result i64)
            (i64.atomic.rmw.xchg offset=16 (local.get 0) (local.get 1)))
          (func (export "i64.atomic.rmw.cmpxchg") (param i32 i64 i64) (result i64)
            (i64.atomic.rmw.cmpxchg offset=16 (local.get 0) (local.get 1) (local.get 2)))

          (func (export "wait32") (param i32 i64 i64) (result i64)
            (atomic.fence)
            (i64.extend_i32_u (memory.atomic.wait32 offset=16
              (local.get 0) (i32.wrap_i64 (local.get 1)) (local.get 2))))
          (func (export "wait64") (param i32 i64 i64) (result i64)
            (i64.extend_i32_u (memory.atomic.wait64 offset=16
              (local.get 0) (local.get 1) (local.get 2))))
          (func (export "notify") (param i32 i64 i64) (result i64)
            (i64.extend_i32_u (memory.atomic.notify offset=16
              (local.get 0) (i32.wrap_i64 (local.get 1)))))
          (func (export "grow") (param i32) (result i32) (memory.grow (local.get 0)))
          (func (export "size") (result i32) (memory.size))
          (func (export "count_calls") (result i32)
            (global.set $calls (i32.add (global.get $calls) (i32.const 1)))
            (global.get $calls)))
        "#
    );
    // Name of each function, operation, size in bytes of the memory access, and size in bytes of
    // the operands.
    let operations = [
        ("i32.atomic.load8_u", "load", 1, 4),
        ("i32.atomic.store8", "store", 1, 4),
        ("i32.atomic.rmw8.add_u", "add", 1, 4),
        ("i32.atomic.rmw8.sub_u", "sub", 1, 4),
        ("i32.atomic.rmw8.and_u", "and", 1, 4),
        ("i32.atomic.rmw8.or_u", "or", 1, 4),
        ("i32.atomic.rmw8.xor_u", "xor", 1, 4),
        ("i32.atomic.rmw8.xchg_u", "xchg", 1, 4),
        ("i32.atomic.rmw8.cmpxchg_u", "cmpxchg", 1, 4),
        ("i32.atomic.load16_u", "load", 2, 4),
        ("i32.atomic.store16", "store", 2, 4),
        ("i32.atomic.rmw16.add_u", "add", 2, 4),
        ("i32.atomic.rmw16.sub_u", "sub", 2, 4),
        ("i32.atomic.rmw16.and_u", "and", 2, 4),
        ("i32.atomic.rmw16.or_u", "or", 2, 4),
        ("i32.atomic.rmw16.xor_u", "xor", 2, 4),
        ("i32.atomic.rmw16.xchg_u", "xchg", 2, 4),
        ("i32.atomic.rmw16.cmpxchg_u", "cmpxchg", 2, 4),
        ("i32.atomic.load", "load", 4, 4),
        ("i32.atomic.store", "store", 4, 4),
        ("i32.atomic.rmw.add", "add", 4, 4),
        ("i32.atomic.rmw.sub", "sub", 4, 4),
        ("i32.atomic.rmw.and", "and", 4, 4),
        ("i32.atomic.rmw.or", "or", 4, 4),
        ("i32.atomic.rmw.xor", "xor", 4, 4),
        ("i32.atomic.rmw.xchg", "xchg", 4, 4),
        ("i32.atomic.rmw.cmpxchg", "cmpxchg", 4, 4),
        ("i64.atomic.load8_u", "load", 1, 8),
        ("i64.atomic.store8", "store", 1, 8),
        ("i64.atomic.rmw8.add_u", "add", 1, 8),
        ("i64.atomic.rmw8.sub_u", "sub", 1, 8),
        ("i64.atomic.rmw8.and_u", "and", 1, 8),
        ("i64.atomic.rmw8.or_u", "or", 1, 8),
        ("i64.atomic.rmw8.xor_u", "xor", 1, 8),
        ("i64.atomic.rmw8.xchg_u", "xchg", 1, 8),
        ("i64.atomic.rmw8.cmpxchg_u", "cmpxchg", 1, 8),
        ("i64.atomic.load16_u", "load", 2, 8),
        ("i64.atomic.store16", "store", 2, 8),
        ("i64.atomic.rmw16.add_u", "add", 2, 8),
        ("i64.atomic.rmw16.sub_u", "sub", 2, 8),
        ("i64.atomic.rmw16.and_u", "and", 2, 8),
        ("i64.atomic.rmw16.or_u", "or", 2, 8),
        ("i64.atomic.rmw16.xor_u", "xor", 2, 8),
        ("i64.atomic.rmw16.xchg_u", "xchg", 2, 8),
        ("i64.atomic.rmw16.cmpxchg_u", "cmpxchg", 2, 8),
        ("i64.atomic.load32_u", "load", 4, 8),
        ("i64.atomic.store32", "store", 4, 8),
        ("i64.atomic.rmw32.add_u", "add", 4, 8),
        ("i64.atomic.rmw32.sub_u", "sub", 4, 8),
        ("i64.atomic.rmw32.and_u", "and", 4, 8),
        ("i64.atomic.rmw32.or_u", "or", 4, 8),
        ("i64.atomic.rmw32.xor_u", "xor", 4, 8),
        ("i64.atomic.rmw32.xchg_u", "xchg", 4, 8),
        ("i64.atomic.rmw32.cmpxchg_u", "cmpxchg", 4, 8),
        ("i64.atomic.load", "load", 8, 8),
        ("i64.atomic.store", "store", 8, 8),
        ("i64.atomic.rmw.add", "add", 8, 8),
        ("i64.atomic.rmw.sub", "sub", 8, 8),
        ("i64.atomic.rmw.and", "and", 8, 8),
        ("i64.atomic.rmw.or", "or", 8, 8),
        ("i64.atomic.rmw.xor", "xor", 8, 8),
        ("i64.atomic.rmw.xchg", "xchg", 8, 8),
        ("i64.atomic.rmw.cmpxchg", "cmpxchg", 8, 8),
        ("wait32", "wait", 4, 4),
        ("wait64", "wait", 8, 8),
        ("notify", "notify", 4, 4),
    ];

    let mut rng = 0x2545_f491_4f6c_dd1du64;
    for shared in [true, false] {
        if !shared {
            // Content of the memory section: one memory with a maximum of 5 pages. The flags are
            // `3` if the memory is shared, and `1` if it isn't.
            let [offset] = wasm
                .windows(6)
                .enumerate()
                .filter(|(_, bytes)| *bytes == [5, 4, 1, 3, 1, 5])
                .map(|(offset, _)| offset)
                .collect::<Vec<_>>()[..]
            else {
                panic!()
            };
            wasm[offset + 3] = 1;
        }

        let module = Mmap::read_write_exec()
            .with_jit_write_access(|alloc| Builder::new(&wasm, alloc).build())
            .unwrap_or_else(|err| panic!("{err}"));
        let module = alloc::sync::Arc::new(module);
        assert_eq!(module.has_shared_memory(), shared);

        let first = Instance::new(
            module,
            Box::new_in([0u64; 1024], Mmap::read_write()),
            Mmap::read_write(),
        )
        .unwrap_or_else(|err| panic!("{err}"));
        let second = first.new_thread(Box::new_in([0u64; 1024], Mmap::read_write()));
        let mut threads = vec![first];
        match second {
            Ok(second) => {
                assert!(shared);
                threads.push(second);
            }
            Err(Error::MemoryNotShared) => assert!(!shared),
            Err(err) => panic!("{err}"),
        }

        let mut num_calls = vec![0i32; threads.len()];
        let mut memory = vec![0u8; 65536];
        memory[65532..].copy_from_slice(b"abcd");

        for step in 0..100_000 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let thread_index = usize::try_from((rng >> 40) % 1024)
                .unwrap_or_else(|_| unreachable!())
                % threads.len();
            let thread = &mut threads[thread_index];

            // The globals aren't shared between the threads.
            num_calls[thread_index] += 1;
            assert!(matches!(
                thread.call("count_calls", &[]),
                Ok(RunOutcome::Return(values))
                    if values == [Value::I32(num_calls[thread_index])]
            ));

            // The size of the memory is.
            if step % 30_000 == 29_999 {
                let old_pages = memory.len() / 65536;
                let Ok(RunOutcome::MemoryGrow { delta: 2 }) = thread.call("grow", &[Value::I32(2)])
                else {
                    panic!()
                };
                let result = thread.grow_memory(2);
                if old_pages + 2 <= 5 {
                    assert_eq!(
                        result.and_then(|n| usize::try_from(n).ok()),
                        Some(old_pages)
                    );
                    memory.resize(memory.len() + 2 * 65536, 0);
                } else {
                    assert_eq!(result, None);
                }
                let pages = i32::try_from(memory.len() / 65536).unwrap_or_else(|_| unreachable!());
                for thread in &mut threads {
                    assert!(matches!(
                        thread.call("size", &[]),
                        Ok(RunOutcome::Return(values)) if values == [Value::I32(pages)]
                    ));
                }
                continue;
            }

            let (name, operation, access_size, operand_size) =
                operations[usize::try_from((rng >> 20) % 65536).unwrap_or_else(|_| unreachable!())
                    % operations.len()];
            // Most of the time, either at the start or around the end of the memory, and aligned.
            let mut address = usize::try_from(rng % 32).unwrap_or_else(|_| unreachable!());
            if (rng >> 5) % 4 == 0 {
                address += memory.len() - 32;
            }
            if (rng >> 7) % 8 != 0 {
                address -= address % 8;
            }
            let operand_mask = u64::MAX >> (64 - operand_size * 8);
            let access_mask = u64::MAX >> (64 - access_size * 8);
            // The instructions have an offset of 16.
            let range = address + 16..address + 16 + access_size;
            let current = memory.get(range.clone()).map(|bytes| {
                let mut value = [0; 8];
                value[..access_size].copy_from_slice(bytes);
                u64::from_le_bytes(value)
            });
            // Small values, as otherwise the comparisons would never succeed.
            let mut operand = rng.rotate_left(17);
            if (rng >> 10) % 2 == 0
                && let Some(current) = current
            {
                operand = current;
            }
            let replacement = rng.rotate_left(39);

            let outcome = thread.call(
                name,
                &[
                    Value::I32(i32::try_from(address).unwrap_or_else(|_| unreachable!())),
                    Value::I64(operand.cast_signed()),
                    Value::I64(replacement.cast_signed()),
                ],
            );

            if operation == "wait" && !shared {
                assert!(matches!(
                    outcome,
                    Err(Error::Trap(Trap::WaitOnUnsharedMemory))
                ));
                continue;
            }
            let Some(current) = current else {
                assert!(matches!(outcome, Err(Error::Trap(Trap::OutOfBounds))));
                continue;
            };
            if range.start % access_size != 0 {
                assert!(matches!(outcome, Err(Error::Trap(Trap::UnalignedAtomic))));
                continue;
            }

            let operand = operand & operand_mask;
            let start = u32::try_from(range.start).unwrap_or_else(|_| unreachable!());
            let (new_value, expected_result) = match operation {
                "load" => (current, current),
                "store" => (operand, 0),
                "add" => (current.wrapping_add(operand), current),
                "sub" => (current.wrapping_sub(operand), current),
                "and" => (current & operand, current),
                "or" => (current | operand, current),
                "xor" => (current ^ operand, current),
                "xchg" => (operand, current),
                "cmpxchg" if current == operand => (replacement, current),
                "cmpxchg" => (current, current),
                "wait" | "notify" => (current, 1),
                _ => unreachable!(),
            };

            let outcome = match outcome {
                Ok(RunOutcome::AtomicWait {
                    address,
                    expected,
                    timeout,
                }) => {
                    assert_eq!(operation, "wait");
                    assert_eq!(address, start);
                    assert_eq!(timeout, replacement.cast_signed());
                    let actual = match expected {
                        Value::I32(value) => u64::from(value.cast_unsigned()),
                        Value::I64(value) => value.cast_unsigned(),
                        _ => panic!(),
                    };
                    assert_eq!(actual, operand);
                    assert_eq!(
                        thread.atomic_load(address, expected) == Some(expected),
                        current == operand
                    );
                    assert_eq!(thread.atomic_load(address + 1, expected), None);
                    thread.resume(Some(Value::I32(1)))
                }
                Ok(RunOutcome::AtomicNotify { address, count }) => {
                    assert_eq!(operation, "notify");
                    assert_eq!(address, start);
                    assert_eq!(u64::from(count), operand);
                    thread.resume(Some(Value::I32(1)))
                }
                outcome => outcome,
            };
            let Ok(RunOutcome::Return(values)) = outcome else {
                panic!()
            };
            assert_eq!(
                values,
                [Value::I64(expected_result.cast_signed())],
                "{name}"
            );
            memory[range].copy_from_slice(&(new_value & access_mask).to_le_bytes()[..access_size]);

            // The bytes around must not have been modified, no matter which thread reads them.
            let around = start.saturating_sub(16);
            let around_len =
                32.min(u32::try_from(memory.len()).unwrap_or_else(|_| unreachable!()) - around);
            for thread in &threads {
                assert_eq!(
                    thread.read_memory(around, around_len).as_deref(),
                    Some(
                        &memory[usize::try_from(around).unwrap_or_else(|_| unreachable!())..]
                            [..usize::try_from(around_len).unwrap_or_else(|_| unreachable!())]
                    ),
                    "{name}"
                );
            }
        }
    }
}

/// Executes random `memory.init` and `data.drop` instructions from multiple threads that share their
/// memory, and compares the outcome with a simple model. Each thread drops its segments
/// independently from the others.
#[test]
fn random_data_segments_operations() {
    let wasm = wat_to_wasm::wat_to_wasm!(
        r#"
        (module
          (memory 1 1 shared)
          (data "hello world")
          (data (i32.const 65530) "active")
          (data "")
          (data "0123456789abcdefghijklmnopqrstuvwxyz")

          (func (export "init0") (param i32 i32 i32)
            (memory.init 0 (local.get 0) (local.get 1) (local.get 2)))
          (func (export "init1") (param i32 i32 i32)
            (memory.init 1 (local.get 0) (local.get 1) (local.get 2)))
          (func (export "init2") (param i32 i32 i32)
            (memory.init 2 (local.get 0) (local.get 1) (local.get 2)))
          (func (export "init3") (param i32 i32 i32)
            (memory.init 3 (local.get 0) (local.get 1) (local.get 2)))
          (func (export "drop0") (data.drop 0))
          (func (export "drop1") (data.drop 1))
          (func (export "drop2") (data.drop 2))
          (func (export "drop3") (data.drop 3)))
        "#
    );

    let module = alloc::sync::Arc::new(
        Mmap::read_write_exec()
            .with_jit_write_access(|alloc| Builder::new(&wasm, alloc).build())
            .unwrap_or_else(|err| panic!("{err}")),
    );

    let mut rng = 0x9e37_79b9_7f4a_7c15u64;
    let mut num_success = 0;
    for _ in 0..50 {
        let first = Instance::new(
            alloc::sync::Arc::clone(&module),
            Box::new_in([0u64; 1024], Mmap::read_write()),
            Mmap::read_write(),
        )
        .unwrap_or_else(|err| panic!("{err}"));
        let second = first
            .new_thread(Box::new_in([0u64; 1024], Mmap::read_write()))
            .unwrap_or_else(|err| panic!("{err}"));
        let mut threads = [first, second];

        // Content of each segment from the point of view of each thread. Active segments are
        // dropped when the module is instantiated.
        let mut segments = [[
            &b"hello world"[..],
            &[],
            &[],
            &b"0123456789abcdefghijklmnopqrstuvwxyz"[..],
        ]; 2];
        let mut memory = vec![0u8; 65536];
        memory[65530..].copy_from_slice(b"active");

        for _ in 0..200 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            // Independent random values.
            let [
                thread_index,
                segment_index,
                drop,
                dest,
                dest_at_end,
                src,
                len,
                extreme,
                extreme_index,
                extreme_offset,
            ] = [
                (0, 2),
                (1, 4),
                (3, 64),
                (9, 40),
                (15, 2),
                (16, 14),
                (20, 14),
                (24, 16),
                (28, 3),
                (30, 4),
            ]
            .map(|(shift, max)| {
                usize::try_from((rng >> shift) % max).unwrap_or_else(|_| unreachable!())
            });
            let thread = &mut threads[thread_index];
            let segment = &mut segments[thread_index][segment_index];

            if drop == 0 {
                let name = ["drop0", "drop1", "drop2", "drop3"][segment_index];
                assert!(matches!(
                    thread.call(name, &[]),
                    Ok(RunOutcome::Return(values)) if values.is_empty()
                ));
                *segment = &[];
                continue;
            }

            // Often close to the limits, and sometimes extremely large.
            let mut parameters = [dest + dest_at_end * 65500, src, len];
            if extreme == 0 {
                parameters[extreme_index] =
                    usize::try_from(u32::MAX).unwrap_or_else(|_| unreachable!()) - extreme_offset;
            }
            let [dest, src, len] = parameters;
            let outcome = thread.call(
                ["init0", "init1", "init2", "init3"][segment_index],
                &parameters.map(|parameter| {
                    Value::I32(
                        u32::try_from(parameter)
                            .unwrap_or_else(|_| unreachable!())
                            .cast_signed(),
                    )
                }),
            );
            if let (Some(source), Some(dest)) = (
                segment.get(src..src + len),
                memory.get_mut(dest..dest + len),
            ) {
                assert!(matches!(
                    outcome,
                    Ok(RunOutcome::Return(values)) if values.is_empty()
                ));
                dest.copy_from_slice(source);
                num_success += 1;
            } else {
                assert!(matches!(outcome, Err(Error::Trap(Trap::OutOfBounds))));
            }
            for thread in &threads {
                assert_eq!(thread.read_memory(0, 65536).as_deref(), Some(&memory[..]));
            }
        }
    }

    // Make sure that the test is meaningful.
    assert!(num_success >= 500, "{num_success}");
}

/// Compiles random modules on multiple CPU cores at once, and checks that the outcome is the same as
/// when compiling them on a single core.
#[test]
fn random_parallel_compilation() {
    // State of the xorshift random number generator.
    let mut rng = 0x2545_f491_4f6c_dd1du64;
    let mut num_errors = 0;
    let mut num_imported = 0;
    // The buffers are reused between modules, including after an error.
    let mut buffers = [const { None::<CompilationBuffers> }; 8];

    for _ in 0..30 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let num_functions = 1 + usize::try_from(rng % 60).unwrap_or_else(|_| unreachable!());
        // Function whose body is invalid, if any.
        let invalid = usize::try_from((rng >> 8) % 100).unwrap_or_else(|_| unreachable!());
        let num_threads = 1 + usize::try_from((rng >> 32) % 8).unwrap_or_else(|_| unreachable!());
        let random_export = (rng >> 40) % 4;

        // Each function adds multiple small constants, then optionally adds the value returned by one
        // of the functions that follow it. Generated from the last to the first.
        let mut bodies = Vec::<Vec<u8>>::new();
        let mut values = Vec::<i32>::new();
        for index in (0..num_functions).rev() {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let random = rng.to_le_bytes();
            let constant = random[0] % 64;
            let num_adds = usize::from(random[1] % 64) >> (random[2] % 6);
            let mut value = i32::from(constant);
            // No local, then `i32.const`.
            let mut body = Vec::from([0, 0x41, constant]);
            for _ in 0..num_adds {
                body.extend([0x41, 1, 0x6a]); // `i32.const 1`, `i32.add`
                value += 1;
            }
            if !values.is_empty() && random[3] % 4 != 0 {
                let callee = usize::from(random[4]) % values.len();
                value = value.wrapping_add(values[callee]);
                let callee =
                    u8::try_from(num_functions - 1 - callee).unwrap_or_else(|_| unreachable!());
                body.extend([0x10, callee, 0x6a]); // `call`, `i32.add`
            }
            if index == invalid {
                body.push(0x1a); // `drop`
            }
            body.push(0x0b);
            bodies.push(body);
            values.push(value);
        }
        bodies.reverse();

        // Encodes a length in LEB128, always in three bytes.
        fn encode_len(len: usize) -> [u8; 3] {
            [0, 7, 14].map(|shift| {
                let bits = u8::try_from((len >> shift) & 0x7f).unwrap_or_else(|_| unreachable!());
                if shift == 14 { bits } else { bits | 0x80 }
            })
        }
        let mut code = encode_len(num_functions).to_vec();
        for body in &bodies {
            code.extend(encode_len(body.len()));
            code.extend(body);
        }
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();
        wasm.extend([1, 5, 1, 0x60, 0, 1, 0x7f]); // Type `() -> i32`.
        wasm.push(3);
        wasm.extend(encode_len(3 + num_functions));
        wasm.extend(encode_len(num_functions));
        wasm.extend(core::iter::repeat_n(0, num_functions));
        wasm.extend([7, 5, 1, 1, b'f', 0, 0]);
        wasm.push(10);
        wasm.extend(encode_len(code.len()));
        wasm.extend(code);

        let expected = Mmap::read_write_exec()
            .with_jit_write_access(|alloc| Builder::new(&wasm, alloc).build());
        let mut compilation = Builder::new(&wasm, Mmap::read_write_exec())
            .prepare()
            .unwrap_or_else(|err| panic!("{err}"));
        assert_eq!(
            compilation.functions_size(),
            bodies.iter().map(|body| body.len()).sum::<usize>()
        );
        std::thread::scope(|scope| {
            for buffers in &mut buffers[..num_threads] {
                let compilation = &compilation;
                scope.spawn(move || {
                    let buffers = buffers.get_or_insert_with(CompilationBuffers::new);
                    // Some threads sometimes stop early.
                    for _ in 0..20 {
                        if !compilation.compile_next(buffers) {
                            break;
                        }
                    }
                });
            }
        });
        // Most of the time, export the code then import it in another compilation.
        let mut exported = None;
        if random_export != 0 {
            exported = compilation.export_code();
            assert_eq!(exported.is_none(), invalid < num_functions);
        }
        if let Some(code) = &exported {
            let mut imported = Builder::new(&wasm, Mmap::read_write_exec())
                .prepare()
                .unwrap_or_else(|err| panic!("{err}"));
            // The functions that have already been compiled are discarded.
            for _ in 0..random_export {
                imported.compile_next(buffers[0].get_or_insert_with(CompilationBuffers::new));
            }
            // SAFETY: the code comes from the same module.
            unsafe { imported.import_code(code) };
            assert!(!imported.compile_next(buffers[0].get_or_insert_with(CompilationBuffers::new)));
            assert!(imported.export_code().as_ref() == Some(code));

            // The relocations below aren't generated on all the architectures.
            let fake_relocs = [
                Reloc::X86CallPCRel4,
                Reloc::X86PCRel4,
                Reloc::Arm64Call,
                Reloc::RiscvCallPlt,
                Reloc::Abs8,
            ]
            .map(|kind| (7, kind, RelocTarget::Host(u64::MAX - 3), -4));
            compilation.compiled.push(CompiledFunction {
                name: (u32::MAX, 5),
                code: vec![1, 2, 3],
                relocs: fake_relocs.into(),
            });
            let with_fake = compilation.export_code().unwrap_or_else(|| panic!());
            assert!(with_fake.starts_with(code));
            // SAFETY: the module is never built.
            unsafe { compilation.import_code(&with_fake) };
            assert!(compilation.export_code() == Some(with_fake));
            let Some(fake) = compilation.compiled.into_iter().last() else {
                panic!()
            };
            assert_eq!((fake.name, &fake.code[..]), ((u32::MAX, 5), &[1, 2, 3][..]));
            for (reloc, expected) in fake.relocs.iter().zip([
                Reloc::X86CallPCRel4,
                Reloc::X86PCRel4,
                Reloc::Arm64Call,
                Reloc::RiscvCallPlt,
                Reloc::Abs8,
            ]) {
                assert_eq!((reloc.0, reloc.1, reloc.3), (7, expected, -4));
                assert!(matches!(reloc.2, RelocTarget::Host(addr) if addr == u64::MAX - 3));
            }
            assert_eq!(fake.relocs.len(), 5);

            compilation = imported;
            num_imported += 1;
        }
        let module = Mmap::read_write_exec().with_jit_write_access(|_| compilation.finish());

        let (expected, module) = match (expected, module) {
            (Ok(expected), Ok(module)) => (expected, module),
            (Err(Error::Parse(_)), Err(Error::Parse(_))) => {
                assert!(invalid < num_functions);
                num_errors += 1;
                continue;
            }
            _ => panic!(),
        };
        assert!(invalid >= num_functions);
        assert_eq!(module.code_layout, expected.code_layout);
        assert_eq!(module.exports, expected.exports);
        // SAFETY: both allocations have this size and are entirely initialized.
        let [code, expected_code] = [&module, &expected].map(|module| unsafe {
            core::slice::from_raw_parts(module.code.as_ptr(), module.code_layout.size())
        });
        // The compiled code only contains relative addresses.
        assert!(code == expected_code);

        let mut instance = Instance::new(
            &module,
            Box::new_in([0u64; 16384], Mmap::read_write()),
            Mmap::read_write(),
        )
        .unwrap_or_else(|err| panic!("{err}"));
        assert_eq!(
            instance
                .call("f", &[])
                .unwrap_or_else(|err| panic!("{err}")),
            RunOutcome::Return(vec![Value::I32(values[num_functions - 1])])
        );
    }

    assert!((5..25).contains(&num_errors), "{num_errors}");
    assert!(num_imported >= 5, "{num_imported}");
}

/// Compiles random functions twice, once with calls to a function that does nothing, and once with
/// these calls removed. As the locals only have to be saved and reloaded around calls, comparing the
/// outcomes checks that all the locals that are needed are properly preserved.
#[test]
fn random_locals_across_calls() {
    fn next_random(rng: &mut u64) -> u8 {
        *rng ^= *rng << 13;
        *rng ^= *rng >> 7;
        *rng ^= *rng << 17;
        rng.to_le_bytes()[3]
    }

    /// Writes random statements. `depth` is the number of constructs that contain them, not
    /// including the function. Calls are written as `call`.
    fn write_statements(
        rng: &mut u64,
        body: &mut Vec<u8>,
        num_locals: u8,
        depth: u8,
        call: [u8; 2],
    ) {
        for _ in 0..next_random(rng) % 12 {
            let a = next_random(rng) % num_locals;
            let b = next_random(rng) % num_locals;
            let constant = next_random(rng) % 64;
            match next_random(rng) % 16 {
                // `a = b + constant`, where `local.tee` followed with `drop` is sometimes used.
                0..=2 => body.extend([0x20, b, 0x42, constant, 0x7c, 0x21, a]),
                3 => body.extend([0x20, b, 0x42, constant, 0x7c, 0x22, a, 0x1a]),
                // `global0 = global0 * 31 + a`
                4..=5 => body.extend([0x23, 0, 0x42, 31, 0x7e, 0x20, a, 0x7c, 0x24, 0]),
                // Same, with a call while `a` is on the operand stack.
                6..=9 => {
                    body.extend([0x20, a]);
                    body.extend(call);
                    body.extend([0x23, 0, 0x42, 31, 0x7e, 0x7c, 0x24, 0]);
                }
                10 if depth < 5 => {
                    body.extend([0x02, 0x40]);
                    write_statements(rng, body, num_locals, depth + 1, call);
                    body.push(0x0b);
                }
                11 if depth < 5 => {
                    // `loop`, which starts with `global1 -= 1; if (global1 == 0) return;`
                    body.extend([0x03, 0x40, 0x23, 1, 0x41, 1, 0x6b, 0x24, 1]);
                    body.extend([0x23, 1, 0x45, 0x04, 0x40, 0x0f, 0x0b]);
                    write_statements(rng, body, num_locals, depth + 1, call);
                    // `if (a & 1) continue;`
                    body.extend([0x20, a, 0xa7, 0x41, 1, 0x71, 0x0d, 0, 0x0b]);
                }
                12 if depth < 5 => {
                    // `if (a & 1)`
                    body.extend([0x20, a, 0xa7, 0x41, 1, 0x71, 0x04, 0x40]);
                    write_statements(rng, body, num_locals, depth + 1, call);
                    if constant % 2 == 0 {
                        body.push(0x05);
                        write_statements(rng, body, num_locals, depth + 1, call);
                    }
                    body.push(0x0b);
                }
                13 => {
                    // `if (a & 1) br;`
                    let target = constant % (depth + 1);
                    body.extend([0x20, a, 0xa7, 0x41, 1, 0x71, 0x0d, target]);
                }
                14 if constant % 4 == 0 => body.extend([0x0c, b % (depth + 1)]),
                15 if constant % 4 == 0 => {
                    // `br_table` on `a & 3`, with two targets and a default one.
                    body.extend([0x20, a, 0xa7, 0x41, 3, 0x71, 0x0e, 2]);
                    body.extend([a, b, constant].map(|target| target % (depth + 1)));
                }
                _ => {}
            }
        }
    }

    // State of the xorshift random number generator.
    let mut rng = 0x2545_f491_4f6c_dd1du64;
    let mut num_with_many_calls = 0;
    for _ in 0..60 {
        // The first two locals are parameters.
        let num_locals = 3 + next_random(&mut rng) % 80;
        // The locals are less often overwritten if there are many statements.
        let num_blocks = 1 + next_random(&mut rng) % 12;
        let [with_calls, without_calls] = [[0x10, 0], [0x01, 0x01]].map(|call| {
            let mut rng = rng;
            // Declares the locals, then `global0 = 0; global1 = 200;`
            let mut body = Vec::from([1, num_locals - 2, 0x7e, 0x42, 0, 0x24, 0]);
            body.extend([0x41, 0xc8, 1, 0x24, 1]);
            for _ in 0..num_blocks {
                body.extend([0x02, 0x40]);
                write_statements(&mut rng, &mut body, num_locals, 1, call);
                body.push(0x0b);
            }
            body.push(0x0b);
            body
        });
        next_random(&mut rng);
        if with_calls.windows(2).filter(|w| *w == [0x10, 0]).count() > 64 {
            num_with_many_calls += 1;
        }

        // Encodes a length in LEB128, always in three bytes.
        fn encode_len(len: usize) -> [u8; 3] {
            [0, 7, 14].map(|shift| {
                let bits = u8::try_from((len >> shift) & 0x7f).unwrap_or_else(|_| unreachable!());
                if shift == 14 { bits } else { bits | 0x80 }
            })
        }
        let mut code = Vec::from([4]);
        for body in [
            &[0, 0x0b][..],
            &with_calls,
            &without_calls,
            &[0, 0x23, 0, 0x0b],
        ] {
            code.extend(encode_len(body.len()));
            code.extend(body);
        }
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();
        // Types `() -> ()`, `(i64, i64) -> ()`, and `() -> i64`.
        wasm.extend([1, 13, 3, 0x60, 0, 0, 0x60, 2, 0x7e, 0x7e, 0]);
        wasm.extend([0x60, 0, 1, 0x7e]);
        wasm.extend([3, 5, 4, 0, 1, 1, 2]);
        // Two mutable globals of types `i64` and `i32`.
        wasm.extend([6, 11, 2, 0x7e, 1, 0x42, 0, 0x0b, 0x7f, 1, 0x41, 0, 0x0b]);
        wasm.extend([7, 13, 3, 1, b'a', 0, 1, 1, b'b', 0, 2, 1, b'g', 0, 3]);
        wasm.push(10);
        wasm.extend(encode_len(code.len()));
        wasm.extend(code);

        let module = Mmap::read_write_exec()
            .with_jit_write_access(|alloc| Builder::new(&wasm, alloc).build())
            .unwrap_or_else(|err| panic!("{err}"));
        let mut instance = Instance::new(
            &module,
            Box::new_in([0u64; 16384], Mmap::read_write()),
            Mmap::read_write(),
        )
        .unwrap_or_else(|err| panic!("{err}"));
        for _ in 0..4 {
            let params = [(); 2].map(|_| Value::I64(i64::from(next_random(&mut rng))));
            let [outcome, expected] = ["a", "b"].map(|function| {
                assert_eq!(
                    instance
                        .call(function, &params)
                        .unwrap_or_else(|err| panic!("{err}")),
                    RunOutcome::Return(vec![])
                );
                instance
                    .call("g", &[])
                    .unwrap_or_else(|err| panic!("{err}"))
            });
            assert_eq!(outcome, expected);
        }
    }
    assert!(num_with_many_calls > 6, "{num_with_many_calls}");
}

/// Executes random programs that throw and catch exceptions, and compares them with an interpreter.
/// Each program is executed a second time after `wasi-to-redshirt` has added a scheduler to it, in which
/// case the functions regularly save and restore their state, including references to exceptions.
#[test]
fn random_exceptions() {
    use alloc::{collections::VecDeque, rc::Rc};
    use wasm_encoder::{BlockType, Catch, ValType};

    mod timer_interface {
        interface_bindings::interface_bindings_definitions_only!("../interfaces/timer.cddl");
    }
    use timer_interface::timer;

    // Each function has the local variables 0 to 5 of type `i64`, the first one being its parameter,
    // then 6 to 8 of type `exnref`, then one `i32` and one `f64` that are only used temporarily.
    // The tags have as values `()`, `(i64)`, `(i64, i32, f64)`, and `(i64, exnref)`.

    enum Statement {
        /// `a = b * 3 + constant`
        Set(u32, u32, i64),
        /// Calls the host with the value of the local variable.
        Log(u32),
        /// `a = a + now()`, where `a` stays on the operand stack during the call.
        Now(u32),
        /// `a = a + f(b)`, where `a` stays on the operand stack during the call. The boolean indicates
        /// whether to use `call_indirect`.
        Call(u32, u32, u32, bool),
        /// Creates and forgets many exceptions, and keeps the last one.
        Churn(u32, u32),
        /// Copies a reference.
        SetException(u32, u32),
        /// Throws an exception with the given tag, whose values are calculated from the local variables.
        Throw(u32, u32, u32),
        /// Throws a reference. The first boolean indicates whether to check that it isn't null, and the
        /// second one whether this is done by another function.
        ThrowRef(u32, bool, bool),
        /// `if a & 1 { break label; }`
        BreakIf(u32, usize),
        /// A block, or a loop if the boolean is `true`. The local variable stays on the operand stack, and
        /// is added to itself at the end.
        Block(bool, u32, Vec<Statement>),
        /// The body, then the handlers, with for each of them the tag to catch if any, the local variable
        /// where to put the reference if any, and the local variable where to put the value if any. The
        /// first local variable is used in the same way as for blocks.
        Try(
            u32,
            Vec<Statement>,
            Vec<(Option<u32>, Option<u32>, u32, Vec<Statement>)>,
        ),
    }

    struct Generator {
        rng_state: u64,
        /// Index of the function being generated. Functions only call the next ones.
        function: u32,
        num_functions: u32,
        /// If `false`, the exceptions never contain references.
        nested_exceptions: bool,
    }

    impl Generator {
        fn random(&mut self, max: u32) -> u32 {
            self.rng_state ^= self.rng_state << 13;
            self.rng_state ^= self.rng_state >> 7;
            self.rng_state ^= self.rng_state << 17;
            u32::try_from(self.rng_state >> 32).unwrap_or_else(|_| unreachable!()) % max
        }

        /// `labels` is the number of constructs that it is possible to break out of.
        fn statements(&mut self, labels: usize) -> Vec<Statement> {
            let mut output = Vec::new();
            for _ in 0..1 + self.random(6) {
                let (a, b) = (self.random(6), self.random(6));
                let (exception_a, exception_b) = (6 + self.random(3), 6 + self.random(3));
                let num_tags = if self.nested_exceptions { 4 } else { 3 };
                output.push(match self.random(20) {
                    0..3 => Statement::Set(a, b, i64::from(self.random(100))),
                    3 | 4 => Statement::Log(a),
                    5 | 6 => Statement::Now(a),
                    7..10 if self.function + 1 < self.num_functions => {
                        let next = self.function + 1;
                        let callee = next + self.random(self.num_functions - next);
                        Statement::Call(a, callee, b, self.random(2) == 0)
                    }
                    10 if self.random(4) == 0 => Statement::Churn(exception_a, a),
                    11 => Statement::SetException(exception_a, exception_b),
                    // Exceptions that are necessarily thrown to the caller must be rare.
                    12 if labels != 0 || self.random(8) == 0 => {
                        Statement::Throw(self.random(num_tags), a, exception_a)
                    }
                    13 if labels != 0 || self.random(8) == 0 => {
                        Statement::ThrowRef(exception_a, self.random(30) != 0, self.random(2) == 0)
                    }
                    14 if labels != 0 => Statement::BreakIf(
                        a,
                        usize::try_from(self.random(4)).unwrap_or_else(|_| unreachable!()) % labels,
                    ),
                    15 if labels < 4 => {
                        Statement::Block(self.random(2) == 0, a, self.statements(labels + 1))
                    }
                    16.. if labels < 4 => {
                        let mut body = self.statements(labels + 1);
                        if self.random(2) == 0 {
                            body.push(Statement::Throw(self.random(num_tags), b, exception_b));
                        }
                        // Assign a local variable that only the handlers read, and overwrite it
                        // after having called a function that might throw.
                        let only_in_handlers = self.random(6);
                        body.insert(0, Statement::Set(only_in_handlers, b, 1));
                        let position = usize::try_from(self.random(3))
                            .unwrap_or_else(|_| unreachable!())
                            .clamp(1, body.len());
                        let other = (only_in_handlers + 1) % 6;
                        body.splice(
                            position..position,
                            [
                                if self.random(2) == 0 {
                                    Statement::Churn(exception_b, a)
                                } else {
                                    Statement::SetException(exception_b, exception_a)
                                },
                                Statement::Now(a),
                                Statement::ThrowRef(exception_b, true, true),
                                Statement::Set(only_in_handlers, other, 2),
                            ],
                        );
                        let handlers = (0..self.random(4))
                            .map(|_| {
                                let mut handler = self.statements(labels + 1);
                                handler.insert(0, Statement::Log(only_in_handlers));
                                (
                                    (self.random(4) != 0).then(|| self.random(num_tags)),
                                    (self.random(2) == 0).then(|| 6 + self.random(3)),
                                    self.random(6),
                                    handler,
                                )
                            })
                            .collect::<Vec<_>>();
                        Statement::Try(a, body, handlers)
                    }
                    _ => continue,
                });
            }
            output
        }
    }

    struct Exception {
        tag: u32,
        value: i64,
        inner: Option<Rc<Exception>>,
    }

    /// Reason why the execution doesn't continue with the next statement.
    enum Interrupt {
        Break(usize),
        Return,
        Throw(Rc<Exception>),
        NullReference,
    }

    struct Interpreter<'a> {
        /// Content of each function, and the local variable whose value it returns.
        functions: &'a [(Vec<Statement>, u32)],
        fuel: i32,
        num_now: i64,
        logs: Vec<i64>,
        num_caught: usize,
    }

    impl Interpreter<'_> {
        fn function(&mut self, index: u32, param: i64) -> Result<i64, Interrupt> {
            let mut numbers = [param, 0, 0, 0, 0, 0];
            let mut exceptions = [None, None, None];
            let functions = self.functions;
            let index = usize::try_from(index).unwrap_or_else(|_| unreachable!());
            let (statements, result) = &functions[index];
            match self.statements(statements, &mut numbers, &mut exceptions) {
                Ok(()) | Err(Interrupt::Return) => {}
                Err(err) => return Err(err),
            }
            Ok(numbers[usize::try_from(*result).unwrap_or_else(|_| unreachable!())])
        }

        fn statements(
            &mut self,
            statements: &[Statement],
            numbers: &mut [i64; 6],
            exceptions: &mut [Option<Rc<Exception>>; 3],
        ) -> Result<(), Interrupt> {
            let number = |n: u32| usize::try_from(n).unwrap_or_else(|_| unreachable!());
            let exception = |n: u32| number(n) - 6;
            for statement in statements {
                match statement {
                    Statement::Set(a, b, constant) => {
                        numbers[number(*a)] =
                            numbers[number(*b)].wrapping_mul(3).wrapping_add(*constant);
                    }
                    Statement::Log(a) => self.logs.push(numbers[number(*a)]),
                    Statement::Now(a) => {
                        self.num_now += 1;
                        numbers[number(*a)] = numbers[number(*a)].wrapping_add(self.num_now);
                    }
                    Statement::Call(a, callee, b, _) => {
                        let result = self.function(*callee, numbers[number(*b)])?;
                        numbers[number(*a)] = numbers[number(*a)].wrapping_add(result);
                    }
                    Statement::Churn(a, b) => {
                        exceptions[exception(*a)] = Some(Rc::new(Exception {
                            tag: 1,
                            value: numbers[number(*b)].wrapping_add(699),
                            inner: None,
                        }));
                    }
                    Statement::SetException(a, b) => {
                        exceptions[exception(*a)] = exceptions[exception(*b)].clone();
                    }
                    Statement::Throw(tag, a, b) => {
                        return Err(Interrupt::Throw(Rc::new(Exception {
                            tag: *tag,
                            value: numbers[number(*a)],
                            inner: (*tag == 3)
                                .then(|| exceptions[exception(*b)].clone())
                                .flatten(),
                        })));
                    }
                    Statement::ThrowRef(a, check, _) => match &exceptions[exception(*a)] {
                        Some(exception) => return Err(Interrupt::Throw(Rc::clone(exception))),
                        None if *check => {}
                        None => return Err(Interrupt::NullReference),
                    },
                    Statement::BreakIf(a, label) => {
                        if numbers[number(*a)] & 1 != 0 {
                            return Err(Interrupt::Break(*label));
                        }
                    }
                    Statement::Block(is_loop, a, body) => {
                        let saved = numbers[number(*a)];
                        loop {
                            if *is_loop {
                                self.fuel -= 1;
                                if self.fuel <= 0 {
                                    return Err(Interrupt::Return);
                                }
                            }
                            match self.statements(body, numbers, exceptions) {
                                // Loops continue if the variable is odd.
                                Ok(()) if *is_loop && numbers[number(*a)] & 1 != 0 => {}
                                Ok(()) | Err(Interrupt::Break(0)) => break,
                                Err(Interrupt::Break(n)) => return Err(Interrupt::Break(n - 1)),
                                Err(err) => return Err(err),
                            }
                        }
                        numbers[number(*a)] = numbers[number(*a)].wrapping_add(saved);
                    }
                    Statement::Try(a, body, handlers) => {
                        let saved = numbers[number(*a)];
                        let mut outcome = self.statements(body, numbers, exceptions);
                        if let Err(Interrupt::Throw(thrown)) = &outcome
                            && let Some((tag, reference, value, handler)) = handlers
                                .iter()
                                .find(|(tag, ..)| tag.is_none_or(|tag| tag == thrown.tag))
                        {
                            self.num_caught += 1;
                            if tag.is_some() && thrown.tag != 0 {
                                numbers[number(*value)] = match thrown.tag {
                                    2 => {
                                        // See how the values are calculated below.
                                        let low = i64::from(
                                            u32::try_from(thrown.value & 0xffff_ffff)
                                                .unwrap_or_else(|_| unreachable!())
                                                .cast_signed(),
                                        );
                                        thrown.value.wrapping_add(low) ^ thrown.value
                                    }
                                    _ => thrown.value,
                                };
                            }
                            if *tag == Some(3) {
                                exceptions[0] = thrown.inner.clone();
                            }
                            if let Some(reference) = reference {
                                exceptions[exception(*reference)] = Some(Rc::clone(thrown));
                            }
                            outcome = self.statements(handler, numbers, exceptions);
                        }
                        match outcome {
                            Ok(()) | Err(Interrupt::Break(0)) => {}
                            Err(Interrupt::Break(n)) => return Err(Interrupt::Break(n - 1)),
                            Err(err) => return Err(err),
                        }
                        numbers[number(*a)] = numbers[number(*a)].wrapping_add(saved);
                    }
                }
            }
            Ok(())
        }
    }

    // Indices of the functions: the imports `log`, `now`, and `thread-spawn`, then `_start`,
    // `wasi_thread_start`, `churn`, `throw_ref`, and the random functions.
    /// `labels` contains, for each construct, the number of labels that exist outside of it, and
    /// `num_labels` the total number of labels.
    fn encode(
        function: &mut wasm_encoder::Function,
        statements: &[Statement],
        labels: &mut Vec<u32>,
        num_labels: u32,
    ) {
        for statement in statements {
            let mut code = function.instructions();
            match statement {
                Statement::Set(a, b, constant) => {
                    code.local_get(*b).i64_const(3).i64_mul();
                    code.i64_const(*constant).i64_add().local_set(*a);
                }
                Statement::Log(a) => {
                    code.local_get(*a).call(0);
                }
                Statement::Now(a) => {
                    code.local_get(*a).call(1).i64_add().local_set(*a);
                }
                Statement::Call(a, callee, b, is_indirect) => {
                    code.local_get(*a).local_get(*b);
                    if *is_indirect {
                        code.i32_const(callee.cast_signed()).call_indirect(0, 3);
                    } else {
                        code.call(7 + *callee);
                    }
                    code.i64_add().local_set(*a);
                }
                Statement::Churn(a, b) => {
                    code.local_get(*b).call(5).local_set(*a);
                }
                Statement::SetException(a, b) => {
                    code.local_get(*b).local_set(*a);
                }
                Statement::Throw(tag, a, b) => {
                    // Value that must be ignored.
                    code.i64_const(5);
                    match tag {
                        0 => {}
                        1 => {
                            code.local_get(*a);
                        }
                        2 => {
                            code.local_get(*a).local_get(*a).i32_wrap_i64();
                            code.local_get(*a).f64_reinterpret_i64();
                        }
                        _ => {
                            code.local_get(*a).local_get(*b);
                        }
                    }
                    code.throw(*tag);
                }
                Statement::ThrowRef(a, check, in_function) => {
                    if *check {
                        code.local_get(*a).ref_is_null().i32_eqz();
                        code.if_(BlockType::Empty);
                    }
                    code.local_get(*a);
                    if *in_function {
                        code.call(6);
                    } else {
                        code.throw_ref();
                    }
                    if *check {
                        code.end();
                    }
                }
                Statement::BreakIf(a, label) => {
                    let label = num_labels - 1 - labels[labels.len() - 1 - *label];
                    code.local_get(*a).i32_wrap_i64().i32_const(1).i32_and();
                    code.br_if(label);
                }
                Statement::Block(is_loop, a, body) => {
                    code.local_get(*a).block(BlockType::Empty);
                    let mut num_inner_labels = num_labels + 1;
                    if *is_loop {
                        code.loop_(BlockType::Empty).global_get(0).i32_const(1);
                        code.i32_sub().global_set(0).global_get(0).i32_const(0);
                        code.i32_le_s().if_(BlockType::Empty);
                        // Goes to the end of the function, which has the label 0.
                        code.br(num_labels + 2).end();
                        num_inner_labels += 1;
                    }
                    labels.push(num_labels);
                    encode(function, body, labels, num_inner_labels);
                    labels.pop();
                    let mut code = function.instructions();
                    if *is_loop {
                        code.local_get(*a).i32_wrap_i64().i32_const(1).i32_and();
                        code.br_if(0).end();
                    }
                    code.end().local_get(*a).i64_add().local_set(*a);
                }
                Statement::Try(a, body, handlers) => {
                    code.local_get(*a).block(BlockType::Empty);
                    labels.push(num_labels);
                    // The first handler is the innermost block. Types 7 and above are the types of the
                    // blocks, for each tag, without then with a reference.
                    for (tag, reference, ..) in handlers.iter().rev() {
                        let ty = tag.map_or(0, |tag| tag + 1) * 2 + u32::from(reference.is_some());
                        code.block(BlockType::FunctionType(7 + ty));
                    }
                    let num_handlers =
                        u32::try_from(handlers.len()).unwrap_or_else(|_| unreachable!());
                    let catches = (0..)
                        .zip(handlers)
                        .map(|(label, (tag, reference, ..))| match (*tag, reference) {
                            (Some(tag), None) => Catch::One { tag, label },
                            (Some(tag), Some(_)) => Catch::OneRef { tag, label },
                            (None, None) => Catch::All { label },
                            (None, Some(_)) => Catch::AllRef { label },
                        })
                        .collect::<Vec<_>>();
                    code.try_table(BlockType::Empty, catches);
                    encode(function, body, labels, num_labels + num_handlers + 2);
                    function.instructions().end().br(num_handlers);
                    for (remaining, (tag, reference, value, handler)) in
                        (0..num_handlers).rev().zip(handlers)
                    {
                        let mut code = function.instructions();
                        code.end();
                        if let Some(reference) = reference {
                            code.local_set(*reference);
                        }
                        match tag {
                            None | Some(0) => {}
                            Some(1) => {
                                code.local_set(*value);
                            }
                            Some(2) => {
                                code.local_set(10).local_set(9).local_get(9);
                                code.i64_extend_i32_s().i64_add().local_get(10);
                                code.i64_reinterpret_f64().i64_xor().local_set(*value);
                            }
                            Some(_) => {
                                // If both are the same variable, it must contain the exception.
                                if *reference == Some(6) {
                                    code.drop().local_set(*value);
                                } else {
                                    code.local_set(6).local_set(*value);
                                }
                            }
                        }
                        encode(function, handler, labels, num_labels + 1 + remaining);
                        function.instructions().br(remaining);
                    }
                    labels.pop();
                    let mut code = function.instructions();
                    code.end().local_get(*a).i64_add().local_set(*a);
                }
            }
        }
    }

    let mut generator = Generator {
        rng_state: 0x2545_f491_4f6c_dd1d,
        function: 0,
        num_functions: 0,
        nested_exceptions: false,
    };
    let mut num_caught = 0;
    let mut num_now = 0;
    let mut num_finished = 0;
    let mut num_uncaught = 0;
    for iteration in 0..40 {
        // `wasi-to-redshirt` doesn't support exceptions that contain references.
        generator.nested_exceptions = iteration % 2 == 0;
        generator.num_functions = 2 + generator.random(5);
        let functions = (0..generator.num_functions)
            .map(|index| {
                generator.function = index;
                (generator.statements(0), generator.random(6))
            })
            .collect::<Vec<_>>();

        let mut interpreter = Interpreter {
            functions: &functions,
            fuel: 50,
            num_now: 0,
            logs: Vec::new(),
            num_caught: 0,
        };
        let expected = match interpreter.function(0, 1) {
            Ok(result) => {
                interpreter.logs.push(result);
                num_finished += 1;
                None
            }
            Err(Interrupt::Throw(_)) => {
                num_uncaught += 1;
                Some(Trap::UncaughtException)
            }
            Err(Interrupt::NullReference) => Some(Trap::NullExceptionReference),
            Err(Interrupt::Break(_) | Interrupt::Return) => unreachable!(),
        };
        num_caught += interpreter.num_caught;

        let mut types = wasm_encoder::TypeSection::new();
        let exnref = ValType::EXNREF;
        types.ty().function([ValType::I64], []);
        types.ty().function([], [ValType::I64]);
        types.ty().function([ValType::I32], [ValType::I32]);
        types.ty().function([ValType::I64], [ValType::I64]);
        types.ty().function([], []);
        types.ty().function([ValType::I32; 2], []);
        types.ty().function([ValType::I64], [exnref]);
        let mut tags_values = vec![
            vec![],
            vec![],
            vec![ValType::I64],
            vec![ValType::I64, ValType::I32, ValType::F64],
        ];
        if generator.nested_exceptions {
            tags_values.push(vec![ValType::I64, exnref]);
        }
        for values in &tags_values {
            types.ty().function([], values.iter().copied());
            types.ty().function(
                [],
                values.iter().copied().chain([exnref]).collect::<Vec<_>>(),
            );
        }
        let first_tag_type = types.len();
        let mut tags = wasm_encoder::TagSection::new();
        // The first entry corresponds to the absence of a tag.
        for (n, values) in (0..).zip(&tags_values[1..]) {
            types.ty().function(values.iter().copied(), []);
            tags.tag(wasm_encoder::TagType {
                kind: wasm_encoder::TagKind::Exception,
                func_type_idx: first_tag_type + n,
            });
        }
        let throw_ref_type = types.len();
        types.ty().function([exnref], []);

        let mut imports = wasm_encoder::ImportSection::new();
        for (ty, module, name) in [
            (0, "env", "log"),
            (1, "wasi:clocks/monotonic-clock", "now"),
            (2, "wasi", "thread-spawn"),
        ] {
            imports.import(module, name, wasm_encoder::EntityType::Function(ty));
        }

        let mut function_types = wasm_encoder::FunctionSection::new();
        let mut code = wasm_encoder::CodeSection::new();
        // `_start`
        function_types.function(4);
        let mut function = wasm_encoder::Function::new([]);
        function.instructions().i64_const(1).call(7).call(0).end();
        code.function(&function);
        // `wasi_thread_start`
        function_types.function(5);
        let mut function = wasm_encoder::Function::new([]);
        function.instructions().end();
        code.function(&function);
        // `churn`, which throws and catches 700 exceptions.
        function_types.function(6);
        let mut function = wasm_encoder::Function::new([(1, exnref), (1, ValType::I64)]);
        let mut instructions = function.instructions();
        instructions.loop_(BlockType::Empty);
        instructions.block(BlockType::Result(exnref));
        instructions.try_table(BlockType::Empty, [Catch::AllRef { label: 0 }]);
        instructions.local_get(0).local_get(2).i64_add().throw(1);
        instructions.end().unreachable().end().local_set(1);
        instructions.local_get(2).i64_const(1).i64_add();
        instructions.local_tee(2).i64_const(700).i64_lt_s();
        instructions.br_if(0).end().local_get(1).end();
        code.function(&function);
        // `throw_ref`
        function_types.function(throw_ref_type);
        let mut function = wasm_encoder::Function::new([]);
        function.instructions().local_get(0).throw_ref().end();
        code.function(&function);
        for (statements, result) in &functions {
            function_types.function(3);
            let mut function = wasm_encoder::Function::new([
                (5, ValType::I64),
                (3, exnref),
                (1, ValType::I32),
                (1, ValType::F64),
            ]);
            function.instructions().block(BlockType::Empty);
            encode(&mut function, statements, &mut Vec::new(), 1);
            let mut instructions = function.instructions();
            instructions.end().local_get(*result).end();
            code.function(&function);
        }

        let num_functions = generator.num_functions;
        let mut module = wasm_encoder::Module::new();
        module
            .section(&types)
            .section(&imports)
            .section(&function_types)
            .section(
                wasm_encoder::TableSection::new().table(wasm_encoder::TableType {
                    element_type: wasm_encoder::RefType::FUNCREF,
                    table64: false,
                    minimum: num_functions.into(),
                    maximum: None,
                    shared: false,
                }),
            )
            .section(
                wasm_encoder::MemorySection::new().memory(wasm_encoder::MemoryType {
                    minimum: 1,
                    maximum: Some(10),
                    memory64: false,
                    shared: true,
                    page_size_log2: None,
                }),
            )
            .section(&tags)
            .section(wasm_encoder::GlobalSection::new().global(
                wasm_encoder::GlobalType {
                    val_type: ValType::I32,
                    mutable: true,
                    shared: false,
                },
                &wasm_encoder::ConstExpr::i32_const(50),
            ))
            .section(
                wasm_encoder::ExportSection::new()
                    .export("_start", wasm_encoder::ExportKind::Func, 3)
                    .export("wasi_thread_start", wasm_encoder::ExportKind::Func, 4),
            )
            .section(wasm_encoder::ElementSection::new().active(
                None,
                &wasm_encoder::ConstExpr::i32_const(0),
                wasm_encoder::Elements::Functions(
                    (7..7 + num_functions).collect::<Vec<_>>().into(),
                ),
            ))
            .section(&code);
        let original = module.finish();
        let mut programs = vec![("_start", original)];
        if !generator.nested_exceptions {
            let rewritten = wasi_to_redshirt::rewrite(
                &programs[0].1,
                &[],
                &[],
                wasi_to_redshirt::FilesystemAccess::None,
            )
            .unwrap_or_else(|err| panic!("{err}"));
            programs.push(("main", rewritten));
        }

        for (entry_point, wasm) in programs {
            let module = Mmap::read_write_exec()
                .with_jit_write_access(|alloc| Builder::new(&wasm, alloc).build())
                .unwrap_or_else(|err| panic!("{err}"));
            let imports = module
                .imports_by_index()
                .map(|(module, name, _)| (module, name))
                .collect::<Vec<_>>();
            let mut instance = Instance::new(
                &module,
                Box::new_in([0u64; 16384], Mmap::read_write()),
                Mmap::read_write(),
            )
            .unwrap_or_else(|err| panic!("{err}"));

            let mut logs = Vec::new();
            let mut num_now_calls = 0u32;
            // Messages to return from `wait_for_message`.
            let mut messages = VecDeque::<Vec<u8>>::new();
            let args: &[Value] = if entry_point == "main" {
                &[Value::I32(0)]
            } else {
                &[]
            };
            let mut outcome = instance.call(entry_point, args);
            let trap = loop {
                outcome = match outcome {
                    Ok(RunOutcome::Return(_)) => break None,
                    Err(Error::Trap(trap)) => break Some(trap),
                    Err(err) => panic!("{err}"),
                    Ok(RunOutcome::MemoryGrow { delta }) => {
                        let pages = instance.grow_memory(delta).unwrap_or_else(|| panic!());
                        instance.resume(Some(Value::I32(pages.cast_signed())))
                    }
                    Ok(RunOutcome::AtomicNotify { .. }) => instance.resume(Some(Value::I32(0))),
                    Ok(RunOutcome::AtomicWait { .. }) => panic!(),
                    Ok(RunOutcome::ImportCall { import, args }) => {
                        let import = usize::try_from(import).unwrap_or_else(|_| unreachable!());
                        match (imports[import], &args[..]) {
                            (("env", "log"), [Value::I64(value)]) => {
                                logs.push(*value);
                                instance.resume(None)
                            }
                            (("wasi:clocks/monotonic-clock", "now"), []) => {
                                num_now_calls += 1;
                                instance.resume(Some(Value::I64(num_now_calls.into())))
                            }
                            (
                                ("interface", "wait_for_message"),
                                [Value::I32(address), Value::I32(_)],
                            ) => {
                                let message = messages.pop_front().unwrap_or_else(|| panic!());
                                instance
                                    .write_memory(address.cast_unsigned(), &message)
                                    .unwrap_or_else(|| panic!());
                                let len = i32::try_from(message.len()).unwrap_or_else(|_| panic!());
                                instance.resume(Some(Value::I32(len)))
                            }
                            (
                                (_, "request"),
                                [Value::I32(id), Value::I32(address), Value::I32(len)],
                            ) => {
                                let request = instance
                                    .read_memory(address.cast_unsigned(), len.cast_unsigned())
                                    .unwrap_or_else(|| panic!());
                                let mut response = Vec::new();
                                if timer::MonotonicNowRequest::decode(&request).is_ok() {
                                    num_now_calls += 1;
                                    timer::MonotonicNowResponse {
                                        tag: (),
                                        nanoseconds: num_now_calls.into(),
                                    }
                                    .encode_into(|bytes| response.extend_from_slice(bytes));
                                } else {
                                    assert!(timer::WakeUpInRequest::decode(&request).is_ok());
                                    timer::WakeUpInResponse { tag: () }
                                        .encode_into(|bytes| response.extend_from_slice(bytes));
                                }
                                let mut message = vec![0x58, 0x20];
                                message.extend([0xab; 32]);
                                message.extend([2, 0x1a]);
                                message.extend(id.to_be_bytes());
                                message.push(
                                    0x40 | u8::try_from(response.len())
                                        .unwrap_or_else(|_| panic!()),
                                );
                                message.extend(response);
                                messages.push_back(message);
                                instance.resume(None)
                            }
                            _ => panic!(),
                        }
                    }
                };
            };

            assert_eq!(logs, interpreter.logs, "{iteration} {entry_point} {trap:?}");
            assert_eq!(i64::from(num_now_calls), interpreter.num_now);
            if entry_point == "main" {
                num_now += num_now_calls;
                // The scheduler ends the program with a trap.
                assert_eq!(trap, expected.or(Some(Trap::Unreachable)));
            } else {
                assert_eq!(trap, expected);
            }
        }
    }

    // Make sure that the test is meaningful.
    assert!(num_caught >= 20, "{num_caught}");
    assert!(num_now >= 20, "{num_now}");
    assert!(num_finished >= 8, "{num_finished}");
    assert!(num_uncaught >= 8, "{num_uncaught}");
}
