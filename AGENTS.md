## Rust coding style

- Use imports from `core` and `alloc` whenever possible.
- Try to be `#![no_std]`-compatible whenever possible. Avoid using the `std` as much as possible.
- Prefer duplicating code over using loop/block labels.
- If reviewing a pull request or a commit targeting the `main` branch, deny any `dbg!()` expression. Furthermore, if a `#![no_std]` or `#![cfg_attr(not(test), no_std)]` or similar line of code is commented out, this was most likely meant to be temporary and should be flagged as a mistake.
- Use the `hashbrown` library instead of `std::collections::HashMap` and `std::collections::HashSet`.
- Never use the default hasher in hash maps, but always either explicitly the FNV hasher or the SipHasher. Prefer the FNV hasher, and use the SipHasher only for user input.
- Avoid using the `Read`, `Write`, `AsyncRead`, or `AsyncWrite` traits unless a dependency forces us to use them.
- Always sort dependencies alphabetically in `Cargo.toml`.
- Avoid creating private functions that are less than 5 lines of code, or that are less than 150 lines of code and only have one call site. Instead prefer inlining the function body at its call site.
- In modules marked as `#![cfg(test)]`, avoid creating any constant at the module level, and avoid creating any function at the module level that isn't marked as `#[test]`.
- When writing tests, prefer creating one or a few fuzzing tests that test everything at once (for example by generating random inputs or random sequences of operations and checking the outcome), rather than many small tests that each check one specific case.
- Avoid putting a function in non-trait `impl` blocks if that function doesn't take as parameter `self`, `Self`, or some variant of it.
- Avoid creating non-public `const` items, except if they contain an arbitrary magic value whose only property is that it must always be the same across multiple locations of the code. Public `const` items should always be a well-defined value such as `MIN`, `MAX`, or `PI`.
- For `f32` and `f64` linear math operations in `tgst-engine-graphics`, prefer using `algebraic_add/sub/mul/div` over regular operations.
- Avoid using `as`. For infallible operations (such as u16 to f32), use the `From` trait. For other operations, use the `TryFrom` trait when available. When a `TryFrom` implementation is not available (e.g. `f64` to `f32`, or `f32` to `u64`), isolate the operation in a standalone function in a module named `util` at the root of the crate and add the appropriate `#![allow(clippy::*)]` lints to silence any related warning.
- The reasons why a function can panic should be explained in a sentence under a section named `# Panic` in the doc-comments of the function. Do not mention panic reasons that come from a bad trait implementation, such as passing an iterator whose `Iterator::size_hint` function returns an inaccurate number of items.
- Do not add `type Foo = Bar;` items, neither public nor private, unless explicitly permitted. However they can make sense in rare occasions, so existing items should be kept.
- Avoid `let variable = expr;` statements when `expr` is a simple variable or only loading the value of a field (such as in `self.foo`).
- Trait imports should end with `as _` (e.g. `use Trait as _;`), unless the trait is explicitly named in a public API.
- Never use `*` in imports (such as in `use foo::*;`), and never do `use some_library::prelude::*;`.
- Prefer using the `some_crate::Trait::trait_function(object)` syntax over importing `some_crate::Trait`, unless `some_crate::Trait` is already present in the list of imports.
- Avoid plain `Option::unwrap()`. Prefer `unwrap_or_else(|| unreachable!())` when the only way the `Option` could be `None` is a bug in the implementation of the module rather than a bad input from the public API. When the reason why `Option` can't contain `None` isn't straight-forward, put a comment inside of the closure passed to `unwrap_or_else`. Also, prefer the `let Some(_) = foo else { panic!() }` syntax over `unwrap_or_else` when it doesn't add too many extra lines of code. All that also applies similarly to `Result::unwrap()`.
- When implementing the `Debug` trait on a public struct or public enum, do not print field values that are implementation details. If all fields are implementation details, simply implement the `fmt()` function as `formatter.debug_struct(...).finish()`.
- When a function simply returns the value of a field or a reference to a field, or forwards the call to a different function (adjusting parameters or not), add the `#[inline]` attribute to it.
- Prefer using `core::num::NonZero` whenever a field, a parameter, or a return value must never be equal to `0`.
- When using the `Iterator::collect()` function, always specify the type of the output container, for example `.collect::<Vec<_>>()`.
- Functions that return iterators or lists should specify in their name the ordering (or lack of) of the items, for example `items_unordered()` or `items_by_name()`.
- Avoid using lazy initialization (such as `std::sync::OnceLock` or the `lazy-static` crate) as much as possible. Prefer performing the initialization actively and passing the outcome as parameter.
- Avoid saving closures in local variables. Only use closures when passed as function parameter.
- All parameters passed to functions must have valid invariants. An object whose internal state is invalid must never be passed as parameter to a function.
- When the code has a known flaw, such as a bug, a missing feature, an unhandled edge case, or a temporary workaround, add a `TODO` or `FIXME` comment next to the relevant code that explains the flaw.

## Downloading the compiled kernel

Compiling the Linux kernel takes a long time. Unless you are modifying the kernel itself, download the x86-64 kernel compiled by the CI instead. Every CI run uploads it as an artifact named `kernel-x86_64-uefi`, which contains `kernel.efi` and `modules`. There is no artifact for AArch64.

List the artifacts of the `main` branch, most recent first. Never use an artifact that comes from a fork:

```sh
gh api 'repos/tomaka/redshirt2/actions/artifacts?name=kernel-x86_64-uefi&per_page=100' --jq '.artifacts[] | select(.expired | not) | .workflow_run as $run | select($run.head_branch == "main" and $run.head_repository_id == $run.repository_id) | "\(.id) \($run.head_sha)"'
```

Pick the first one whose commit has the same kernel inputs as your working directory, meaning that this command succeeds:

```sh
git diff --quiet <head_sha> -- xtask/linux-*.tar.gz xtask/kernel-builder-Dockerfile xtask/src/build_kernel.rs
```

If there is none, the kernel has to be compiled. Otherwise, from the root of the repository:

```sh
gh api repos/tomaka/redshirt2/actions/artifacts/<id>/zip > /tmp/kernel.zip && \
rm -rf target/kernel/x86_64-uefi && \
mkdir -p target/kernel && \
unzip -q /tmp/kernel.zip -d target/kernel/x86_64-uefi && \
touch target/kernel/x86_64-uefi/kernel.efi
```

The `touch` is necessary, as `xtask` compiles the kernel again if `kernel.efi` is older than its inputs. Afterwards, `cargo run -- build --target x86_64-uefi` and `cargo run -- run` use the downloaded kernel.

GitHub redirects the download to a host of the form `productionresultssa<n>.blob.core.windows.net`. If your environment blocks this host, tell the user, as `*.blob.core.windows.net` must then be allowed in the network settings of the environment.
