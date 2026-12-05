#![cfg(test)]

use super::{Builder, Error, Instance, Module, RunOutcome, Trap, Value};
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

    let module = Builder::new(&wasm, Mmap::read_write_exec())
        .build()
        .unwrap_or_else(|err| panic!("{err}"));
    let mut instance = Instance::new(&module, Mmap::read_write(), Mmap::read_write())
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
                // Deep enough to grow the Wasm stack many times.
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
                assert_eq!(instance.memory(), &memory[..]);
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
