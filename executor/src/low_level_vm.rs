//! Minimal WebAssembly virtual machine.
//!
//! Parses a Wasm module with `wasmparser`, translates every function to Cranelift IR by hand
//! (using `cranelift-frontend`), compiles it to machine code for the architecture the VM is
//! compiled for with `cranelift-codegen`,
//! and executes it directly.
//!
//! Supported subset:
//!
//! - Function imports only, each with at most four parameters and at most one result. No start
//!   function.
//! - Only `i32`, `i64`, `f32` and `f64` value types (no SIMD), plus references to exceptions, which
//!   can't be used in globals, tables, imports, nor exports. No other kind of reference.
//! - Control flow (`block`, `loop`, `if`/`else`, `br`, `br_if`, `br_table`, `return`,
//!   `unreachable`), direct and indirect calls, locals, globals, all integer and floating
//!   point arithmetic and conversions, including the non-trapping float-to-int conversions.
//!   NaNs aren't canonicalized, which Wasm allows: the bits of a NaN produced by an arithmetic
//!   instruction depend on the architecture.
//! - At most one linear memory, with explicit bounds checks, including `memory.copy`,
//!   `memory.fill`, `memory.init`, and `data.drop`. Data segments can be active or passive.
//! - Shared memories and all the atomic instructions. See below.
//! - Exceptions, with non-imported tags. The legacy instructions (`try`, `catch`, `delegate`, etc.)
//!   aren't supported. See below.
//! - Any number of non-imported `funcref` tables, initialized by active element segments and
//!   only accessible through `call_indirect`. As no instruction can modify them, their content
//!   is shared between all the instances of a module.
//!
//! # Supported platforms
//!
//! The VM doesn't depend on the operating system, but only supports little-endian 64-bit
//! architectures for which Cranelift supports tail calls and whose relocations are handled
//! by [`Builder::build`]: x86-64, AArch64 and RISC-V 64. [`Builder::build`] returns
//! [`Error::Unsupported`] on other architectures.
//!
//! # Execution model
//!
//! The Wasm code never stores anything on the native stack across calls between Wasm
//! functions. Instead, each instance owns a *Wasm stack*, which is a fixed-size buffer passed by
//! the user, and in which each active Wasm function has a frame.
//!
//! Each compiled Wasm function has the signature `fn(vmctx, resume_idx)` and uses the `tail`
//! calling convention. A `resume_idx` of 0 starts the function from the beginning, and a
//! `resume_idx` of `k` (with `k >= 1`) continues the execution of the function right after its
//! `k`-th call site, after reloading its locals and operand stack from its frame.
//!
//! - Calling a Wasm function consists in writing the parameters to the values buffer, saving
//!   the operand stack and the locals of the caller that are still needed in its frame, writing
//!   the header of the frame of the callee (see [`FRAME_HEADER_SLOTS`]), then tail-calling the
//!   callee. Locals that are needed after many calls always stay in the frame instead.
//! - Returning from a Wasm function consists in writing the results to the values buffer, then
//!   tail-calling the caller with the resume index found in the header of the frame.
//!
//! Since every transfer of control between Wasm functions is a tail call, the native stack never
//! grows. Whenever the compiled code executes a plain `return`, the execution goes back to the
//! host, which reads the `status` field of the [`VmCtx`] in order to determine what happened:
//!
//! - The called function has returned.
//! - The Wasm code calls an imported function. The host gets a [`RunOutcome::ImportCall`] and
//!   can later continue the execution with [`Instance::resume`].
//! - The Wasm code executes `memory.grow`. The host gets a [`RunOutcome::MemoryGrow`], can
//!   grow the memory with [`Instance::grow_memory`], and can later continue the execution with
//!   [`Instance::resume`].
//! - The Wasm code traps, including when the frame of a Wasm function doesn't fit in the Wasm
//!   stack. All traps are explicit checks in the compiled code, and no signal
//!   handler is involved.
//!
//! In each case, the code to call in order to continue the execution and its resume index are
//! written to the `resume_fn` and `resume_idx` fields of the [`VmCtx`].
//!
//! # Exceptions
//!
//! Throwing an exception consists in writing its values to the values buffer and its tag to the
//! [`VmCtx`], then jumping to the code that compares the tag with the `catch` clauses of the innermost
//! `try_table`. If none matches, this code jumps to the one of the parent `try_table`, and so on.
//!
//! If no `try_table` of the function catches the exception, the function returns to its caller, but
//! with [`RESUME_IDX_EXCEPTION`] added to the resume index. In that situation, the caller either
//! restores its state and jumps to the code of the `try_table` that contains the call site, or, if
//! there is none, immediately returns to its own caller in the same way. `try_table` consequently costs
//! nothing when no exception is thrown.
//!
//! References to exceptions are opaque 64-bit numbers, equal to 0 if null. The exceptions themselves are
//! stored by the host, and only if the Wasm code asks for a reference, which is the case of `catch_ref`
//! and `catch_all_ref`. In order to find out which exceptions can be freed, the host looks for
//! their references in the Wasm stack, where all the active functions have saved their state.
//!
//! # Threads
//!
//! If the memory of the module is shared, [`Instance::new_thread`] creates additional instances
//! that access the same memory, and that can be executed in parallel by different CPU cores. Each
//! of these instances has its own globals and its own Wasm stack.
//!
//! As the other threads might be executing, a shared memory can't be moved. For this reason, its
//! maximum size, which Wasm requires modules to specify, is allocated immediately, and growing
//! the memory only modifies the size that the bounds checks use.
//!
//! The `memory.atomic.wait32`, `memory.atomic.wait64`, and `memory.atomic.notify` instructions are
//! implemented by the host. See [`RunOutcome::AtomicWait`] and [`RunOutcome::AtomicNotify`].
//!
//! # Allocations
//!
//! The memory of the compiled code, of the Wasm stacks, and of the linear memories is
//! obtained from implementations of [`Allocator`] passed by the user. The Wasm stack is
//! passed as an already-allocated `Box<[u64], TStackAlloc>`. [`Instance::grow_memory`]
//! calls [`Allocator::grow_zeroed`] on the allocator of the linear memory of the instance.

use alloc::{
    borrow::Cow, boxed::Box, collections::BTreeMap, string::String, sync::Arc, vec, vec::Vec,
};
use core::{
    alloc::{Allocator, Layout},
    fmt,
    marker::PhantomData,
    mem::{self, offset_of},
    ptr::{self, NonNull},
    slice,
    sync::atomic::{AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering},
};

use arrayvec::ArrayVec;
use cranelift_codegen::{
    Context, FinalizedRelocTarget,
    binemit::Reloc,
    control::ControlPlane,
    ir::{
        self, AbiParam, AtomicRmwOp, BlockArg, BlockCall, ExtFuncData, ExternalName, InstBuilder,
        JumpTableData, LibCall, MemFlagsData, Signature, UserExternalName, UserFuncName,
        condcodes::{FloatCC, IntCC},
        immediates::{Ieee32, Ieee64, Imm64},
        types,
    },
    isa::{CallConv, OwnedTargetIsa},
    settings::{self, Configurable as _},
};
use cranelift_frontend::{FunctionBuilder, FunctionBuilderContext, Variable};
use wasmparser::{BlockType, FuncType, Operator, Payload, ValType};

mod exceptions;
mod liveness;
mod tests;

/// Size of a Wasm memory page in bytes.
const WASM_PAGE_SIZE: u64 = 65536;

/// Namespace of the [`UserExternalName`]s that designate Wasm functions.
const NAMESPACE_WASM_FUNC: u32 = 0;
/// Namespace of the [`UserExternalName`]s that designate the functions that aren't Wasm
/// functions: the entry trampoline at index 0, and the exit function at index 1. See
/// [`build_entry_trampoline`] and [`build_exit_function`].
const NAMESPACE_HOST: u32 = 1;

/// Alignment of the allocations of the linear memory of each instance.
const MEMORY_ALIGN: usize = 16;

/// Number of `u64` slots at the start of each frame of the Wasm stack. They contain, in order:
/// the address of the code to tail-call when the function returns, the resume index to pass to
/// it, and the offset in bytes of the frame of the caller within the Wasm stack.
/// The rest of the frame contains the locals then the operand stack, saved at each call site,
/// except for the locals that always stay in the frame.
const FRAME_HEADER_SLOTS: u64 = 3;

/// Value written by the compiled code to the `import_idx` field of the [`VmCtx`] before
/// yielding, in order to indicate that it executes `memory.grow` rather than calling an import.
/// Can never be a valid function index, as the validator limits the number of functions.
const IMPORT_IDX_MEMORY_GROW: u32 = u32::MAX;
/// Same as [`IMPORT_IDX_MEMORY_GROW`], for `memory.atomic.wait32`.
const IMPORT_IDX_ATOMIC_WAIT32: u32 = u32::MAX - 1;
/// Same as [`IMPORT_IDX_MEMORY_GROW`], for `memory.atomic.wait64`.
const IMPORT_IDX_ATOMIC_WAIT64: u32 = u32::MAX - 2;
/// Same as [`IMPORT_IDX_MEMORY_GROW`], for `memory.atomic.notify`.
const IMPORT_IDX_ATOMIC_NOTIFY: u32 = u32::MAX - 3;
/// Same as [`IMPORT_IDX_MEMORY_GROW`], in order to store the exception being caught and obtain a
/// reference to it. Never visible from outside of this module.
const IMPORT_IDX_STORE_EXCEPTION: u32 = u32::MAX - 4;
/// Same as [`IMPORT_IDX_MEMORY_GROW`], in order to load the exception that `throw_ref` throws. Never
/// visible from outside of this module.
const IMPORT_IDX_LOAD_EXCEPTION: u32 = u32::MAX - 5;

/// Added to the resume index when a function returns to its caller because of an exception. The
/// number of resume indices of a function is always inferior, as the validator limits the size of
/// functions.
const RESUME_IDX_EXCEPTION: u32 = 1 << 31;

// Values written by the compiled code to the `status` field of the [`VmCtx`] before returning
// to the host.
/// The function called by the host has returned. Its results are in the values buffer.
const STATUS_FINISHED: u32 = 0;
/// The Wasm code calls an import or executes one of the instructions implemented by the host,
/// depending on `import_idx`.
const STATUS_YIELDED: u32 = 1;
/// The frame of a Wasm function doesn't fit in the Wasm stack.
const STATUS_TRAP_STACK_OVERFLOW: u32 = 2;
const STATUS_TRAP_UNREACHABLE: u32 = 3;
const STATUS_TRAP_OUT_OF_BOUNDS: u32 = 4;
const STATUS_TRAP_DIVISION_BY_ZERO: u32 = 5;
const STATUS_TRAP_INTEGER_OVERFLOW: u32 = 6;
const STATUS_TRAP_TABLE_OUT_OF_BOUNDS: u32 = 7;
const STATUS_TRAP_INDIRECT_CALL_TO_NULL: u32 = 8;
const STATUS_TRAP_BAD_SIGNATURE: u32 = 9;
const STATUS_TRAP_INVALID_CONVERSION: u32 = 10;
const STATUS_TRAP_UNALIGNED_ATOMIC: u32 = 11;
const STATUS_TRAP_WAIT_ON_UNSHARED_MEMORY: u32 = 12;
const STATUS_TRAP_UNCAUGHT_EXCEPTION: u32 = 13;
const STATUS_TRAP_NULL_EXCEPTION: u32 = 14;

/// A Wasm value.
///
/// Floating point values are represented by their bits (see [`f32::to_bits`] and
/// [`f64::to_bits`]), so that the payload of NaNs is preserved and values can be compared
/// bit by bit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Value {
    I32(i32),
    I64(i64),
    /// Bits of an `f32`.
    F32(u32),
    /// Bits of an `f64`.
    F64(u64),
}

/// Type of a Wasm value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ValueType {
    I32,
    I64,
    F32,
    F64,
}

/// Error that can happen when compiling or running a module.
#[derive(Debug)]
pub enum Error {
    /// The Wasm bytecode is malformed or invalid.
    Parse(wasmparser::BinaryReaderError),
    /// The module uses a feature that this VM doesn't support.
    Unsupported(&'static str),
    /// Cranelift failed to compile a function.
    Compile,
    /// Failed to allocate memory.
    Allocation,
    /// [`Instance::new_thread`] was called while the memory of the module isn't shared.
    MemoryNotShared,
    /// The requested export doesn't exist or isn't a function.
    NoSuchExport,
    /// The parameters passed to [`Instance::call`] or [`Instance::resume`] don't match the
    /// function signature.
    BadArgs,
    /// [`Instance::resume`] was called while no execution is suspended.
    NotSuspended,
    /// The Wasm code has trapped.
    Trap(Trap),
}

/// Reason why the execution of Wasm code has trapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trap {
    /// An `unreachable` instruction was executed.
    Unreachable,
    /// The memory was accessed out of its bounds.
    OutOfBounds,
    /// An integer division or remainder by zero.
    DivisionByZero,
    /// The result of a signed integer division doesn't fit in its type.
    IntegerOverflow,
    /// The Wasm stack of the instance is too small.
    StackOverflow,
    /// The index passed to `call_indirect` is out of the bounds of the table.
    TableOutOfBounds,
    /// The table element designated by `call_indirect` is null.
    IndirectCallToNull,
    /// The function designated by `call_indirect` doesn't have the expected signature.
    BadSignature,
    /// A NaN was converted to an integer by a trapping conversion instruction. Out of range
    /// conversions are reported as [`Trap::IntegerOverflow`].
    InvalidConversionToInteger,
    /// The address accessed by an atomic instruction isn't a multiple of the size of the access.
    UnalignedAtomic,
    /// `memory.atomic.wait32` or `memory.atomic.wait64` was executed on a memory that isn't shared.
    WaitOnUnsharedMemory,
    /// An exception was thrown and the Wasm code doesn't catch it.
    UncaughtException,
    /// `throw_ref` was executed on a null reference.
    NullExceptionReference,
    /// The Wasm code holds references to too many exceptions.
    TooManyExceptions,
}

/// What happened to the execution of Wasm code after [`Instance::call`] or
/// [`Instance::resume`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunOutcome {
    /// The called function has returned these values.
    Return(Vec<Value>),
    /// The Wasm code has called the imported function whose index is `import` (see
    /// [`Module::imports_by_index`]) with the given arguments. Call [`Instance::resume`] with
    /// the return value in order to continue the execution.
    ImportCall {
        import: u32,
        args: ArrayVec<Value, 4>,
    },
    /// The Wasm code has executed `memory.grow` in order to add `delta` pages to its linear
    /// memory. The memory hasn't been grown yet. Call [`Instance::grow_memory`] in order to grow
    /// it (or don't, in order to deny the request), then call [`Instance::resume`] with the
    /// result of `memory.grow`, which is the previous number of pages as an `i32`, or `-1` if
    /// the memory hasn't been grown.
    MemoryGrow { delta: u32 },
    /// The Wasm code has executed `memory.atomic.wait32` or `memory.atomic.wait64`, in which case
    /// `expected` is respectively a [`Value::I32`] or a [`Value::I64`]. The memory is always
    /// shared, and the address is always valid.
    ///
    /// The value found at `address` (see [`Instance::atomic_load`]) must be compared with
    /// `expected`. If they are different, call [`Instance::resume`] with an `i32` equal to 1.
    /// If they are equal, call [`Instance::resume`] either with 0 after another thread has generated
    /// a [`RunOutcome::AtomicNotify`] with the same address, or with 2 after `timeout`
    /// nanoseconds. There is no timeout if `timeout` is negative.
    ///
    /// In order to not miss any notification, no [`RunOutcome::AtomicNotify`] with the same address
    /// must be processed between the comparison and the moment when the thread is considered as
    /// waiting.
    AtomicWait {
        address: u32,
        expected: Value,
        timeout: i64,
    },
    /// The Wasm code has executed `memory.atomic.notify`. Up to `count` threads that wait on
    /// `address` must be woken up. Call [`Instance::resume`] with the number of threads that have
    /// been woken up, as an `i32`. The address is always valid. If the memory isn't shared, no
    /// thread can be waiting.
    AtomicNotify { address: u32, count: u32 },
}

impl From<wasmparser::BinaryReaderError> for Error {
    fn from(err: wasmparser::BinaryReaderError) -> Self {
        Error::Parse(err)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Parse(err) => write!(f, "invalid Wasm: {err}"),
            Error::Unsupported(what) => write!(f, "unsupported Wasm feature: {what}"),
            Error::Compile => write!(f, "compilation failed"),
            Error::Allocation => write!(f, "failed to allocate memory"),
            Error::MemoryNotShared => write!(f, "the memory of the module isn't shared"),
            Error::NoSuchExport => write!(f, "no such exported function"),
            Error::BadArgs => write!(f, "arguments don't match the function signature"),
            Error::NotSuspended => write!(f, "no execution is suspended"),
            Error::Trap(trap) => write!(f, "Wasm trap: {trap:?}"),
        }
    }
}

/// Context passed as first parameter to every compiled function.
#[repr(C)]
struct VmCtx {
    /// Linear memory. If it isn't shared, allocated with the allocator of the
    /// [`InstanceMemory::Unshared`], [`MEMORY_ALIGN`] and a size of `mem_len`. If it is shared, equal
    /// to the `base` field of the [`SharedMemory`].
    mem_base: NonNull<u8>,
    /// Size in bytes of the linear memory. Always a multiple of [`WASM_PAGE_SIZE`]. Always 0 if
    /// the memory is shared, in which case `shared_mem_len` must be used.
    mem_len: u64,
    /// If the memory is shared, points to the `len` field of the [`SharedMemory`]. Dangling
    /// otherwise.
    shared_mem_len: NonNull<AtomicU64>,
    /// Maximum number of pages of the linear memory. At most 65536.
    mem_max_pages: u64,
    globals: *mut u64,
    /// Buffer used to pass parameters and results between functions, and between the host and
    /// the Wasm code.
    values: *mut u64,
    /// Each table of the module. Points to the `table_infos` field of the [`Module`].
    tables: *const TableInfo,
    /// Each data segment of the module. Points to the `_data_segments` field of the [`Instance`].
    data_segments: *mut DataSegmentInfo,
    /// Address of each compiled function, indexed by function index. Points to the
    /// `func_addrs` field of the [`Module`].
    func_addrs: *const u64,
    /// Wasm stack. Points to the `stack` field of the [`Instance`].
    stack_base: *mut u64,
    /// Size in bytes of the Wasm stack.
    stack_len: u64,
    /// Offset in bytes within the Wasm stack of the frame of the function being executed.
    fp: u64,
    /// Address of the code to call in order to continue the execution, written by the compiled
    /// code before returning to the host, except when it returns [`STATUS_FINISHED`] or a trap.
    resume_fn: u64,
    /// Resume index to pass to `resume_fn`.
    resume_idx: u32,
    /// Why the compiled code has returned to the host. One of the `STATUS_*` constants.
    status: u32,
    /// Index of the import called by the Wasm code, or [`IMPORT_IDX_MEMORY_GROW`], written by
    /// the compiled code before it yields.
    import_idx: u32,
    /// Tag of the exception being thrown. Its values are in the values buffer.
    exception_tag: u32,
    /// Number of values of the exception being thrown.
    exception_len: u32,
    /// Reference to the exception to load or that has been stored. See [`IMPORT_IDX_LOAD_EXCEPTION`]
    /// and [`IMPORT_IDX_STORE_EXCEPTION`].
    exception_ref: u64,
    /// Offset in bytes within the Wasm stack of the end of the frame of the function being executed.
    /// Only written before yielding with [`IMPORT_IDX_STORE_EXCEPTION`].
    stack_top: u64,
}

/// Location and size of a table, accessed by the compiled code.
#[repr(C)]
struct TableInfo {
    /// Pointer to the first element of the table.
    base: *const TableEntry,
    /// Number of elements of the table.
    len: u64,
}

/// Location and size of a data segment, accessed by the compiled code.
#[repr(C)]
struct DataSegmentInfo {
    /// Pointer to the first byte of the segment. Points to the `data` field of the [`Module`].
    base: *const u8,
    /// Size in bytes of the segment. Set to 0 when the segment is dropped, which is always the case
    /// of active segments.
    len: u64,
}

/// Element of a table, accessed by the compiled code.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
struct TableEntry {
    /// Address of the compiled function, or 0 if the element is null.
    func: u64,
    /// Identifier of the signature of the function. Two functions have the same identifier if
    /// and only if they have the same signature. `u64::MAX` if the element is null.
    type_id: u64,
}

/// Signature of a Wasm function, restricted to the supported types. References to exceptions are
/// represented as `i64`s, and two different Wasm signatures can thus be equal.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FuncSig {
    params: Vec<ir::Type>,
    results: Vec<ir::Type>,
}

impl FuncSig {
    fn from_wasm(ty: &FuncType) -> Result<Self, Error> {
        Ok(FuncSig {
            params: ty
                .params()
                .iter()
                .map(|t| val_type(*t))
                .collect::<Result<_, _>>()?,
            results: ty
                .results()
                .iter()
                .map(|t| val_type(*t))
                .collect::<Result<_, _>>()?,
        })
    }
}

/// Cranelift signature shared by all the compiled Wasm functions, regardless of their Wasm
/// signature: `fn(vmctx: i64, resume_idx: i32)`, with the `tail` calling convention. See the
/// module-level documentation.
fn wasm_func_signature() -> Signature {
    let mut sig = Signature::new(CallConv::Tail);
    sig.params.push(AbiParam::new(types::I64));
    sig.params.push(AbiParam::new(types::I32));
    sig
}

fn val_type(ty: ValType) -> Result<ir::Type, Error> {
    match ty {
        ValType::I32 => Ok(types::I32),
        ValType::I64 => Ok(types::I64),
        ValType::F32 => Ok(types::F32),
        ValType::F64 => Ok(types::F64),
        ValType::Ref(ty) if is_exception_ref(ty.heap_type()) => Ok(types::I64),
        _ => Err(Error::Unsupported("SIMD or reference value type")),
    }
}

/// Returns `true` if the references to this type are references to exceptions.
fn is_exception_ref(ty: wasmparser::HeapType) -> bool {
    matches!(
        ty,
        wasmparser::HeapType::Abstract {
            shared: false,
            ty: wasmparser::AbstractHeapType::Exn | wasmparser::AbstractHeapType::NoExn,
        }
    )
}

/// Evaluates a constant expression consisting of a single `i32.const`, `i64.const`,
/// `f32.const` or `f64.const`.
fn eval_const_expr(expr: &wasmparser::ConstExpr) -> Result<Value, Error> {
    let mut reader = expr.get_operators_reader();
    let value = match reader.read()? {
        Operator::I32Const { value } => Value::I32(value),
        Operator::I64Const { value } => Value::I64(value),
        Operator::F32Const { value } => Value::F32(value.bits()),
        Operator::F64Const { value } => Value::F64(value.bits()),
        _ => return Err(Error::Unsupported("non-trivial constant expression")),
    };
    match reader.read()? {
        Operator::End => Ok(value),
        _ => Err(Error::Unsupported("non-trivial constant expression")),
    }
}

/// A compiled Wasm module.
///
/// The compiled code is stored in memory allocated by `TCodeAlloc`, which must be executable.
pub struct Module<TCodeAlloc: Allocator> {
    /// Compiled code, allocated with `code_allocator` and `code_layout`.
    code: NonNull<u8>,
    code_layout: Layout,
    code_allocator: TCodeAlloc,
    /// Signature of each function, imported functions first.
    funcs: Vec<FuncSig>,
    /// Imported functions: (module name, field name).
    imports: Vec<(String, String)>,
    /// Exported functions: name => (function index, offset of the compiled function in `code`).
    exports: BTreeMap<String, (u32, usize)>,
    /// Offset in `code` of the entry trampoline. See [`build_entry_trampoline`].
    entry_offset: usize,
    /// Offset in `code` of the exit function. See [`build_exit_function`].
    exit_offset: usize,
    /// Minimum number of pages of the memory, if any.
    memory_pages: Option<u64>,
    /// Maximum number of pages of the memory. 0 if there is no memory.
    memory_max_pages: u64,
    /// `true` if the memory is shared.
    memory_shared: bool,
    globals: Vec<Value>,
    /// Content of each table, after initialization by the element segments. Accessed through
    /// raw pointers in `table_infos`.
    _tables: Vec<Vec<TableEntry>>,
    /// Location of each element of `tables`. Pointed to by the `tables` field of the
    /// [`VmCtx`]s.
    table_infos: Vec<TableInfo>,
    /// Address of each function in the compiled code, indexed by function index, or 0 for
    /// imported functions that haven't been compiled. Pointed to by the `func_addrs` field of
    /// the [`VmCtx`]s.
    func_addrs: Vec<u64>,
    /// Data segments: (offset in memory, bytes). The offset is `None` if the segment is passive.
    /// Pointed to by the [`DataSegmentInfo`]s.
    data: Vec<(Option<u32>, Vec<u8>)>,
    /// Number of `u64` slots of the buffer used to pass parameters and results.
    values_len: usize,
}

/// Prototype for a [`Module`].
pub struct Builder<'a, TCodeAlloc: Allocator> {
    wasm: &'a [u8],
    code_allocator: TCodeAlloc,
}

impl<'a, TCodeAlloc: Allocator> Builder<'a, TCodeAlloc> {
    /// Initializes a new builder for the given Wasm module.
    ///
    /// The compiled code will be written to memory allocated with `code_allocator`. This memory
    /// must be executable.
    #[inline]
    pub fn new(wasm: &'a [u8], code_allocator: TCodeAlloc) -> Self {
        Builder {
            wasm,
            code_allocator,
        }
    }

    /// Parses, validates and compiles the Wasm module.
    ///
    /// Equivalent to calling [`Builder::prepare`] then [`Compilation::finish`]. See the documentation
    /// of the latter about running the [`Module`] on a different CPU core.
    #[inline]
    pub fn build(self) -> Result<Module<TCodeAlloc>, Error> {
        self.prepare()?.finish()
    }

    /// Parses the Wasm module, and validates everything except for the body of the functions.
    ///
    /// The functions are then validated and compiled by the [`Compilation`], which can be shared
    /// between multiple CPU cores.
    pub fn prepare(self) -> Result<Compilation<'a, TCodeAlloc>, Error> {
        let Builder {
            wasm,
            code_allocator,
        } = self;

        let mut validator = wasmparser::Validator::new();
        let mut types = Vec::new();
        // Same as `types`, but where references can be distinguished from numbers.
        let mut wasm_types = Vec::<FuncType>::new();
        let mut tags = Vec::new();
        let mut imports = Vec::new();
        let mut func_types = Vec::new();
        let mut memory_pages = None;
        let mut memory_max_pages = 0;
        let mut memory_shared = false;
        let mut globals = Vec::new();
        let mut exports = Vec::new();
        let mut data = Vec::new();
        let mut tables = Vec::<Vec<TableEntry>>::new();
        // Active element segments: (table index, offset in the table, function indices).
        let mut elements = Vec::<(usize, usize, Vec<Option<u32>>)>::new();
        let mut bodies = Vec::new();

        for payload in wasmparser::Parser::new(0).parse_all(wasm) {
            let payload = payload?;
            // This only validates the function bodies superficially.
            if let wasmparser::ValidPayload::Func(func, body) = validator.payload(&payload)? {
                bodies.push((func, body));
            }
            match payload {
                Payload::TypeSection(reader) => {
                    for ty in reader.into_iter_err_on_gc_types() {
                        let ty = ty?;
                        types.push(FuncSig::from_wasm(&ty)?);
                        wasm_types.push(ty);
                    }
                }
                Payload::FunctionSection(reader) => {
                    for ty in reader {
                        func_types.push(ty?);
                    }
                }
                Payload::MemorySection(reader) => {
                    for mem in reader {
                        let mem = mem?;
                        if mem.memory64 || mem.page_size_log2.is_some() {
                            return Err(Error::Unsupported("non-standard memory"));
                        }
                        if memory_pages.is_some() {
                            return Err(Error::Unsupported("multiple memories"));
                        }
                        memory_pages = Some(mem.initial);
                        // The validator checks that the limits are at most 65536 pages.
                        memory_max_pages = mem.maximum.unwrap_or(65536);
                        memory_shared = mem.shared;
                    }
                }
                Payload::GlobalSection(reader) => {
                    for global in reader {
                        let global = global?;
                        val_type(global.ty.content_type)?;
                        globals.push(eval_const_expr(&global.init_expr)?);
                    }
                }
                Payload::ExportSection(reader) => {
                    for export in reader {
                        let export = export?;
                        if export.kind == wasmparser::ExternalKind::Func {
                            exports.push((String::from(export.name), export.index));
                        }
                    }
                }
                Payload::DataSection(reader) => {
                    for segment in reader {
                        let segment = segment?;
                        // The validator checks that the memory exists, and there is at most one.
                        let offset = match segment.kind {
                            wasmparser::DataKind::Active { offset_expr, .. } => {
                                let Value::I32(offset) = eval_const_expr(&offset_expr)? else {
                                    return Err(Error::Unsupported("data segment offset"));
                                };
                                Some(offset.cast_unsigned())
                            }
                            wasmparser::DataKind::Passive => None,
                        };
                        data.push((offset, segment.data.to_vec()));
                    }
                }
                Payload::ImportSection(reader) => {
                    for import in reader.into_imports() {
                        let import = import?;
                        let wasmparser::TypeRef::Func(ty) = import.ty else {
                            return Err(Error::Unsupported("non-function import"));
                        };
                        // The type section always precedes the import section.
                        let sig = &types[ty as usize];
                        if sig.params.len() > 4 {
                            return Err(Error::Unsupported(
                                "import with more than four parameters",
                            ));
                        }
                        if sig.results.len() > 1 {
                            return Err(Error::Unsupported("import with more than one result"));
                        }
                        let wasm_type = &wasm_types[ty as usize];
                        if wasm_type
                            .params()
                            .iter()
                            .chain(wasm_type.results())
                            .any(|ty| matches!(ty, ValType::Ref(_)))
                        {
                            return Err(Error::Unsupported("import that uses references"));
                        }
                        // Imports always precede the function section.
                        func_types.push(ty);
                        imports.push((String::from(import.module), String::from(import.name)));
                    }
                }
                Payload::StartSection { .. } => return Err(Error::Unsupported("start function")),
                Payload::TableSection(reader) => {
                    for table in reader {
                        let table = table?;
                        if table.ty.element_type != wasmparser::RefType::FUNCREF
                            || table.ty.table64
                            || table.ty.shared
                            || !matches!(table.init, wasmparser::TableInit::RefNull)
                        {
                            return Err(Error::Unsupported("non-standard table"));
                        }
                        let len =
                            usize::try_from(table.ty.initial).map_err(|_| Error::Allocation)?;
                        let mut entries = Vec::new();
                        entries
                            .try_reserve_exact(len)
                            .map_err(|_| Error::Allocation)?;
                        entries.resize(
                            len,
                            TableEntry {
                                func: 0,
                                type_id: u64::MAX,
                            },
                        );
                        tables.push(entries);
                    }
                }
                Payload::ElementSection(reader) => {
                    for element in reader {
                        let element = element?;
                        // Passive and declared segments can only be used by instructions that
                        // aren't supported, and can thus be ignored.
                        let wasmparser::ElementKind::Active {
                            table_index,
                            offset_expr,
                        } = element.kind
                        else {
                            continue;
                        };
                        let Value::I32(offset) = eval_const_expr(&offset_expr)? else {
                            return Err(Error::Unsupported("element segment offset"));
                        };
                        let mut items = Vec::new();
                        match element.items {
                            wasmparser::ElementItems::Functions(reader) => {
                                for func_idx in reader {
                                    items.push(Some(func_idx?));
                                }
                            }
                            wasmparser::ElementItems::Expressions(_, reader) => {
                                for expr in reader {
                                    let mut ops = expr?.get_operators_reader();
                                    let item = match ops.read()? {
                                        Operator::RefFunc { function_index } => {
                                            Some(function_index)
                                        }
                                        Operator::RefNull { .. } => None,
                                        _ => {
                                            return Err(Error::Unsupported(
                                                "non-trivial element expression",
                                            ));
                                        }
                                    };
                                    let Operator::End = ops.read()? else {
                                        return Err(Error::Unsupported(
                                            "non-trivial element expression",
                                        ));
                                    };
                                    items.push(item);
                                }
                            }
                        }
                        // The table section always precedes the element section, and the
                        // validator checks that the table exists.
                        let table_index = usize::try_from(table_index.unwrap_or(0))
                            .unwrap_or_else(|_| unreachable!());
                        // The validator doesn't check that element segments fit in the table.
                        let offset = usize::try_from(offset.cast_unsigned())
                            .map_err(|_| Error::Unsupported("out-of-bounds element segment"))?;
                        if tables[table_index]
                            .len()
                            .checked_sub(offset)
                            .is_none_or(|room| room < items.len())
                        {
                            return Err(Error::Unsupported("out-of-bounds element segment"));
                        }
                        elements.push((table_index, offset, items));
                    }
                }
                Payload::TagSection(reader) => {
                    for tag in reader {
                        tags.push(tag?.func_type_idx);
                    }
                }
                _ => {}
            }
        }

        // The user of the VM could otherwise provide invalid references.
        if exports.iter().any(|(_, func_idx)| {
            let ty = &wasm_types[func_types[*func_idx as usize] as usize];
            ty.params()
                .iter()
                .chain(ty.results())
                .any(|ty| matches!(ty, ValType::Ref(_)))
        }) {
            return Err(Error::Unsupported("exported function that uses references"));
        }

        let funcs = func_types
            .iter()
            .map(|idx| types[*idx as usize].clone())
            .collect::<Vec<FuncSig>>();
        // Includes the types that aren't the type of any function, as `call_indirect` writes the
        // parameters to the values buffer, and as `throw` writes the values of the exception.
        let values_len = types
            .iter()
            .map(|sig| sig.params.len().max(sig.results.len()))
            .max()
            .unwrap_or(0)
            // `memory.atomic.wait32` and `memory.atomic.wait64` have three parameters.
            .max(3);

        // Identifier of the signature of each type, used to check the signature of the
        // functions called with `call_indirect`. Wasm requires types to be compared
        // structurally, hence why the identifier is the index of the first identical type.
        let type_ids = wasm_types
            .iter()
            .map(|sig| {
                let first = wasm_types
                    .iter()
                    .position(|other| other == sig)
                    .unwrap_or_else(|| unreachable!());
                u64::try_from(first).unwrap_or_else(|_| unreachable!())
            })
            .collect::<Vec<u64>>();

        // Imported functions that are referenced by a table. Since tables contain compiled
        // functions, a wrapper with the signature of a Wasm function is compiled for each of
        // them, at the location of the function index in the `NAMESPACE_WASM_FUNC` namespace.
        let mut wrapped_imports = elements
            .iter()
            .flat_map(|(_, _, items)| items.iter().flatten().copied())
            .filter(|func_idx| (*func_idx as usize) < imports.len())
            .collect::<Vec<u32>>();
        wrapped_imports.sort_unstable();
        wrapped_imports.dedup();

        // A core that starts compiling a large function while the others have nothing left to do makes
        // the whole compilation longer. The largest functions are thus compiled first.
        bodies.sort_by_key(|(_, body)| core::cmp::Reverse(body.range().len()));

        Ok(Compilation {
            code_allocator,
            isa: build_isa()?,
            next_item: AtomicUsize::new(0),
            compiled: crossbeam_queue::SegQueue::new(),
            error: spin::Mutex::new(None),
            types,
            type_ids,
            tags,
            func_types,
            funcs,
            imports,
            wrapped_imports,
            bodies,
            exports,
            elements,
            tables,
            memory_pages,
            memory_max_pages,
            memory_shared,
            globals,
            data,
            values_len,
        })
    }
}

/// Wasm module being compiled. See [`Builder::prepare`].
///
/// In order to use multiple CPU cores, call [`Compilation::compile_next`] in a loop on each of them,
/// then call [`Compilation::finish`]. The outcome doesn't depend on which core compiles which
/// function.
pub struct Compilation<'a, TCodeAlloc: Allocator> {
    /// Allocator for [`Module::code`].
    code_allocator: TCodeAlloc,
    /// Configuration of Cranelift.
    isa: OwnedTargetIsa,
    /// Index of the next item to compile. The items are the Wasm functions of
    /// [`Compilation::bodies`], followed with [`Compilation::wrapped_imports`], followed with the
    /// entry trampoline and the exit function. Can be superior to the number of items.
    next_item: AtomicUsize,
    /// Machine code of the items that have been compiled, in no particular order.
    compiled: crossbeam_queue::SegQueue<CompiledFunction>,
    /// First error that has happened, if any.
    error: spin::Mutex<Option<Error>>,
    /// Content of the type section.
    types: Vec<FuncSig>,
    /// Identifier of the signature of each entry of `types`. See [`TableEntry::type_id`].
    type_ids: Vec<u64>,
    /// Index in `types` of the type of each tag, whose parameters are the values of the exception.
    tags: Vec<u32>,
    /// Index in `types` of the signature of each function, imported functions first.
    func_types: Vec<u32>,
    /// See [`Module::funcs`].
    funcs: Vec<FuncSig>,
    /// See [`Module::imports`].
    imports: Vec<(String, String)>,
    /// Indices of the imported functions that are referenced by a table. Since tables contain
    /// compiled functions, a wrapper with the signature of a Wasm function is compiled for each of
    /// them, and is designated by the index of the import in [`NAMESPACE_WASM_FUNC`].
    wrapped_imports: Vec<u32>,
    /// Body of each function that isn't imported, and what is necessary in order to validate it,
    /// which includes its index. Ordered by decreasing size.
    bodies: Vec<(
        wasmparser::FuncToValidate<wasmparser::ValidatorResources>,
        wasmparser::FunctionBody<'a>,
    )>,
    /// Name and function index of the exported functions.
    exports: Vec<(String, u32)>,
    /// Active element segments: (table index, offset in the table, function indices). They have
    /// been checked to fit in their table.
    elements: Vec<(usize, usize, Vec<Option<u32>>)>,
    /// Content of each table, before initialization by the element segments.
    tables: Vec<Vec<TableEntry>>,
    /// See [`Module::memory_pages`].
    memory_pages: Option<u64>,
    /// See [`Module::memory_max_pages`].
    memory_max_pages: u64,
    /// See [`Module::memory_shared`].
    memory_shared: bool,
    /// See [`Module::globals`].
    globals: Vec<Value>,
    /// See [`Module::data`].
    data: Vec<(Option<u32>, Vec<u8>)>,
    /// See [`Module::values_len`].
    values_len: usize,
}

/// Entry in [`Compilation::compiled`].
struct CompiledFunction {
    /// Namespace and index of the function. See [`NAMESPACE_WASM_FUNC`] and [`NAMESPACE_HOST`].
    name: (u32, u32),
    /// Machine code of the function.
    code: Vec<u8>,
    /// Relocations to apply to the machine code: offset in `code`, kind, target, and addend.
    relocs: Vec<(usize, Reloc, RelocTarget, i64)>,
}

/// Target of a relocation.
enum RelocTarget {
    /// Compiled function designated by its (namespace, index).
    Compiled(u32, u32),
    /// Host function at the given address.
    Host(u64),
}

/// Buffers that [`Compilation::compile_next`] reuses between functions in order to be faster.
///
/// Each CPU core must have its own.
pub struct CompilationBuffers {
    ctx: Context,
    builder_ctx: FunctionBuilderContext,
    validator: wasmparser::FuncValidatorAllocations,
}

impl CompilationBuffers {
    /// Initializes new empty buffers.
    pub fn new() -> Self {
        CompilationBuffers {
            ctx: Context::new(),
            builder_ctx: FunctionBuilderContext::new(),
            validator: wasmparser::FuncValidatorAllocations::default(),
        }
    }
}

impl fmt::Debug for CompilationBuffers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompilationBuffers").finish()
    }
}

impl<'a, TCodeAlloc: Allocator> Compilation<'a, TCodeAlloc> {
    /// Returns the total size in bytes of the functions of the Wasm module, which gives an estimate
    /// of how long the compilation takes in total.
    pub fn functions_size(&self) -> usize {
        self.bodies
            .iter()
            .map(|(_, body)| body.range().len())
            .sum::<usize>()
    }

    /// Validates and compiles one of the functions of the module that no CPU core has started
    /// compiling yet.
    ///
    /// Returns `false` if there isn't any, or if an error has happened, in which case it will be
    /// returned by [`Compilation::finish`]. Other cores might still be compiling a function.
    ///
    /// `buffers` can be reused between modules.
    pub fn compile_next(&self, buffers: &mut CompilationBuffers) -> bool {
        let num_items = self.bodies.len() + self.wrapped_imports.len() + 2;
        // Checked beforehand so that calling this function repeatedly never overflows the counter.
        if self.next_item.load(Ordering::Relaxed) >= num_items {
            return false;
        }
        let item_idx = self.next_item.fetch_add(1, Ordering::Relaxed);
        if item_idx >= num_items {
            return false;
        }
        match self.compile_item(item_idx, buffers) {
            Ok(function) => {
                self.compiled.push(function);
                true
            }
            Err(err) => {
                // Makes the other cores stop as well.
                self.next_item.fetch_max(num_items, Ordering::Relaxed);
                self.error.lock().get_or_insert(err);
                // The buffers can't be reused after having stopped in the middle of a function.
                *buffers = CompilationBuffers::new();
                false
            }
        }
    }

    /// Validates and compiles the item with the given index. See [`Compilation::next_item`].
    fn compile_item(
        &self,
        item_idx: usize,
        buffers: &mut CompilationBuffers,
    ) -> Result<CompiledFunction, Error> {
        let CompilationBuffers {
            ctx,
            builder_ctx,
            validator: validator_allocations,
        } = buffers;
        let Compilation {
            isa,
            types,
            type_ids,
            tags,
            funcs,
            imports,
            wrapped_imports,
            bodies,
            globals,
            ..
        } = self;

        ctx.clear();
        let (namespace, index) = if let Some((validate, body)) = bodies.get(item_idx) {
            let mut validator = wasmparser::FuncToValidate {
                resources: validate.resources.clone(),
                index: validate.index,
                ty: validate.ty,
                features: validate.features,
            }
            .into_validator(mem::take(validator_allocations));
            validator.validate(body)?;
            *validator_allocations = validator.into_allocations();

            ctx.func.signature = wasm_func_signature();
            let builder = FunctionBuilder::new(&mut ctx.func, builder_ctx);
            let mut translator = Translator::new(
                builder,
                types,
                type_ids,
                tags,
                funcs,
                imports.len(),
                globals,
                self.memory_shared,
                usize::try_from(validate.index).unwrap_or_else(|_| unreachable!()),
            );
            let mut local_types = Vec::new();
            for local in body.get_locals_reader()? {
                let (count, ty) = local?;
                let ty = val_type(ty)?;
                for _ in 0..count {
                    local_types.push(ty);
                }
            }
            let num_locals = funcs[translator.func_idx].params.len() + local_types.len();
            let mut live_locals = liveness::live_locals_after_calls(body, num_locals)?;
            // Saving and reloading a local around a call adds a definition of the local, and the
            // time and memory that Cranelift needs increase with the number of definitions
            // multiplied by the size of the function. For this reason, the locals that are needed
            // after many calls always stay in the frame.
            let in_frame = (0..num_locals)
                .map(|i| live_locals.values().filter(|live| live.contains(i)).count() > 32)
                .collect::<Vec<_>>();
            translator.translate_start(&local_types, &in_frame);
            let mut reader = body.get_operators_reader()?;
            let mut op_idx = 0;
            while !reader.eof() {
                translator.live_locals = live_locals.remove(&op_idx);
                translator.translate_op(reader.read()?)?;
                op_idx += 1;
            }
            translator.finish();
            translator.builder.finalize(isa.frontend_config());
            (NAMESPACE_WASM_FUNC, validate.index)
        } else if let Some(&import_idx) = wrapped_imports.get(item_idx - bodies.len()) {
            // The wrapper simply passes its parameters to the import and returns its
            // result, if any.
            let func_idx = import_idx as usize;
            ctx.func.signature = wasm_func_signature();
            let builder = FunctionBuilder::new(&mut ctx.func, builder_ctx);
            let mut translator = Translator::new(
                builder,
                types,
                type_ids,
                tags,
                funcs,
                imports.len(),
                globals,
                self.memory_shared,
                func_idx,
            );
            translator.translate_start(&[], &vec![false; funcs[func_idx].params.len()]);
            for local_index in 0..funcs[func_idx].params.len() {
                translator.translate_op(Operator::LocalGet {
                    local_index: local_index as u32,
                })?;
            }
            translator.translate_op(Operator::Call {
                function_index: import_idx,
            })?;
            translator.translate_op(Operator::End)?;
            translator.finish();
            translator.builder.finalize(isa.frontend_config());
            (NAMESPACE_WASM_FUNC, import_idx)
        } else if item_idx == bodies.len() + wrapped_imports.len() {
            build_entry_trampoline(&mut ctx.func, builder_ctx, isa.frontend_config());
            (NAMESPACE_HOST, 0)
        } else {
            build_exit_function(&mut ctx.func, builder_ctx, isa.frontend_config());
            (NAMESPACE_HOST, 1)
        };
        ctx.func.name = UserFuncName::user(namespace, index);

        let compiled = ctx
            .compile(&**isa, &mut ControlPlane::default())
            .map_err(|_| Error::Compile)?;

        let code = compiled.code_buffer().to_vec();
        let compiled_relocs = compiled.buffer.relocs().to_vec();

        let mut relocs = Vec::with_capacity(compiled_relocs.len());
        for reloc in compiled_relocs {
            let target = match &reloc.target {
                FinalizedRelocTarget::ExternalName(ExternalName::User(name)) => {
                    let name = &ctx.func.params.user_named_funcs()[*name];
                    RelocTarget::Compiled(name.namespace, name.index)
                }
                // Cranelift calls these functions in order to implement the rounding
                // instructions on architectures that don't have an equivalent instruction,
                // such as x86-64 without SSE 4.1. They are called with the default calling
                // convention of the platform, which is `extern "C"`.
                FinalizedRelocTarget::ExternalName(ExternalName::LibCall(libcall)) => {
                    let addr = match libcall {
                        LibCall::CeilF32 => {
                            extern "C" fn ceil_f32(x: f32) -> f32 {
                                libm::ceilf(x)
                            }
                            ceil_f32 as *const ()
                        }
                        LibCall::CeilF64 => {
                            extern "C" fn ceil_f64(x: f64) -> f64 {
                                libm::ceil(x)
                            }
                            ceil_f64 as *const ()
                        }
                        LibCall::FloorF32 => {
                            extern "C" fn floor_f32(x: f32) -> f32 {
                                libm::floorf(x)
                            }
                            floor_f32 as *const ()
                        }
                        LibCall::FloorF64 => {
                            extern "C" fn floor_f64(x: f64) -> f64 {
                                libm::floor(x)
                            }
                            floor_f64 as *const ()
                        }
                        LibCall::TruncF32 => {
                            extern "C" fn trunc_f32(x: f32) -> f32 {
                                libm::truncf(x)
                            }
                            trunc_f32 as *const ()
                        }
                        LibCall::TruncF64 => {
                            extern "C" fn trunc_f64(x: f64) -> f64 {
                                libm::trunc(x)
                            }
                            trunc_f64 as *const ()
                        }
                        LibCall::NearestF32 => {
                            extern "C" fn nearest_f32(x: f32) -> f32 {
                                libm::roundevenf(x)
                            }
                            nearest_f32 as *const ()
                        }
                        LibCall::NearestF64 => {
                            extern "C" fn nearest_f64(x: f64) -> f64 {
                                libm::roundeven(x)
                            }
                            nearest_f64 as *const ()
                        }
                        _ => return Err(Error::Unsupported("relocation target")),
                    };
                    // The VM only supports 64-bit architectures.
                    RelocTarget::Host(u64::try_from(addr.addr()).unwrap_or_else(|_| unreachable!()))
                }
                _ => return Err(Error::Unsupported("relocation target")),
            };
            relocs.push((reloc.offset as usize, reloc.kind, target, reloc.addend));
        }

        Ok(CompiledFunction {
            name: (namespace, index),
            code,
            relocs,
        })
    }

    /// Compiles the functions that haven't been compiled yet, if any, and returns the machine code of
    /// all of them, in an opaque format. It can later be passed to [`Compilation::import_code`] in order
    /// to not compile the same module again.
    ///
    /// The machine code is always the same for a given Wasm module.
    ///
    /// Returns `None` if an error has happened, in which case [`Compilation::finish`] returns it.
    ///
    /// # Panic
    ///
    /// Panics if a call to [`Compilation::compile_next`] has panicked.
    pub fn export_code(&mut self) -> Option<Vec<u8>> {
        let mut buffers = CompilationBuffers::new();
        while self.compile_next(&mut buffers) {}
        drop(buffers);
        if self.error.get_mut().is_some() {
            return None;
        }

        let mut compiled = mem::take(&mut self.compiled)
            .into_iter()
            .collect::<Vec<_>>();
        compiled.sort_unstable_by_key(|function| function.name);

        // All the integers are in little endian. For each function: its name, the length of its code,
        // its number of relocations, its code, and its relocations. Each relocation is made of the
        // offset, the kind, the kind of target, the target, and the addend.
        let mut out = Vec::with_capacity(
            compiled
                .iter()
                .map(|function| 16 + function.code.len() + function.relocs.len() * 22)
                .sum::<usize>(),
        );
        let mut is_supported = true;
        for function in &compiled {
            // Cranelift represents the offsets within a function with `u32`s.
            let [code_len, num_relocs] = [function.code.len(), function.relocs.len()]
                .map(|len| u32::try_from(len).unwrap_or_else(|_| unreachable!()));
            for value in [function.name.0, function.name.1, code_len, num_relocs] {
                out.extend_from_slice(&value.to_le_bytes());
            }
            out.extend_from_slice(&function.code);
            for (offset, kind, target, addend) in &function.relocs {
                let offset = u32::try_from(*offset).unwrap_or_else(|_| unreachable!());
                out.extend_from_slice(&offset.to_le_bytes());
                out.push(match kind {
                    Reloc::X86CallPCRel4 => 0,
                    Reloc::X86PCRel4 => 1,
                    Reloc::Arm64Call => 2,
                    Reloc::RiscvCallPlt => 3,
                    Reloc::Abs8 => 4,
                    _ => {
                        is_supported = false;
                        break;
                    }
                });
                match target {
                    RelocTarget::Compiled(namespace, index) => {
                        out.push(0);
                        out.extend_from_slice(&namespace.to_le_bytes());
                        out.extend_from_slice(&index.to_le_bytes());
                    }
                    RelocTarget::Host(addr) => {
                        out.push(1);
                        out.extend_from_slice(&addr.to_le_bytes());
                    }
                }
                out.extend_from_slice(&addend.to_le_bytes());
            }
        }

        for function in compiled {
            self.compiled.push(function);
        }
        is_supported.then_some(out)
    }

    /// Uses the given machine code instead of compiling the functions. The functions that have already
    /// been compiled are discarded, and [`Compilation::compile_next`] has nothing left to do.
    ///
    /// The body of the functions isn't validated, as this was done when they were compiled.
    ///
    /// # Safety
    ///
    /// `code` must have been returned by [`Compilation::export_code`] for the exact same Wasm module,
    /// during the same execution of the program that uses this library. In particular, the
    /// code contains addresses of functions of this library, and depends on the version of this library
    /// and on the features of the CPU.
    ///
    /// # Panic
    ///
    /// Panics if `code` is truncated.
    pub unsafe fn import_code(&mut self, mut code: &[u8]) {
        self.compiled = crossbeam_queue::SegQueue::new();
        *self.error.get_mut() = None;
        *self.next_item.get_mut() = self.bodies.len() + self.wrapped_imports.len() + 2;

        /// Removes the first `N` bytes of `code` and returns them.
        fn take<const N: usize>(code: &mut &[u8]) -> [u8; N] {
            let Some((bytes, rest)) = code.split_first_chunk::<N>() else {
                panic!("truncated machine code")
            };
            *code = rest;
            *bytes
        }

        while !code.is_empty() {
            let name = (
                u32::from_le_bytes(take(&mut code)),
                u32::from_le_bytes(take(&mut code)),
            );
            // The VM only supports 64-bit architectures.
            let [code_len, num_relocs] = [take(&mut code), take(&mut code)].map(|len| {
                usize::try_from(u32::from_le_bytes(len)).unwrap_or_else(|_| unreachable!())
            });
            let Some((function_code, rest)) = code.split_at_checked(code_len) else {
                panic!("truncated machine code")
            };
            code = rest;
            let relocs = (0..num_relocs)
                .map(|_| {
                    let offset = usize::try_from(u32::from_le_bytes(take(&mut code)))
                        .unwrap_or_else(|_| unreachable!());
                    let [kind, target_kind] = take(&mut code);
                    let kind = match kind {
                        0 => Reloc::X86CallPCRel4,
                        1 => Reloc::X86PCRel4,
                        2 => Reloc::Arm64Call,
                        3 => Reloc::RiscvCallPlt,
                        4 => Reloc::Abs8,
                        // Forbidden by the safety requirements.
                        _ => unreachable!(),
                    };
                    let target = if target_kind == 0 {
                        RelocTarget::Compiled(
                            u32::from_le_bytes(take(&mut code)),
                            u32::from_le_bytes(take(&mut code)),
                        )
                    } else {
                        RelocTarget::Host(u64::from_le_bytes(take(&mut code)))
                    };
                    (offset, kind, target, i64::from_le_bytes(take(&mut code)))
                })
                .collect::<Vec<_>>();
            self.compiled.push(CompiledFunction {
                name,
                code: function_code.to_vec(),
                relocs,
            });
        }
    }

    /// Compiles the functions that haven't been compiled yet, if any, and builds the [`Module`].
    ///
    /// On architectures whose instruction cache isn't coherent with the data cache (AArch64 and
    /// RISC-V), this function makes the compiled code visible to the instruction stream of the
    /// current CPU core only, as doing so for the other cores requires help from the operating
    /// system. Before the [`Module`] is executed on a different CPU core, the user must make
    /// sure that this core doesn't execute stale instructions, for example on Linux by using the
    /// `membarrier` system call with `MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE` on AArch64 or
    /// the `riscv_flush_icache` system call on RISC-V.
    ///
    /// # Panic
    ///
    /// Panics if a call to [`Compilation::compile_next`] has panicked.
    pub fn finish(self) -> Result<Module<TCodeAlloc>, Error> {
        let mut buffers = CompilationBuffers::new();
        while self.compile_next(&mut buffers) {}
        drop(buffers);

        let Compilation {
            code_allocator,
            compiled,
            error,
            type_ids,
            func_types,
            funcs,
            imports,
            wrapped_imports,
            bodies,
            exports,
            elements,
            mut tables,
            memory_pages,
            memory_max_pages,
            memory_shared,
            globals,
            data,
            values_len,
            ..
        } = self;

        if let Some(err) = error.into_inner() {
            return Err(err);
        }

        // Sorting the functions makes the layout of the code always the same.
        let mut compiled = compiled.into_iter().collect::<Vec<_>>();
        compiled.sort_unstable_by_key(|function| function.name);
        assert_eq!(compiled.len(), bodies.len() + wrapped_imports.len() + 2);

        // (namespace, index) => offset in the code.
        let mut offsets =
            hashbrown::HashMap::<(u32, u32), usize, fnv::FnvBuildHasher>::with_capacity_and_hasher(
                compiled.len(),
                fnv::FnvBuildHasher::default(),
            );
        let mut code_len = 0usize;
        for function in &compiled {
            code_len = code_len.next_multiple_of(16);
            offsets.insert(function.name, code_len);
            code_len += function.code.len();
        }

        // Copy the code to executable memory and resolve the relocations.
        // Functions are aligned on 16 bytes relative to the start of the code.
        let code_layout =
            Layout::from_size_align(code_len.max(1), 16).map_err(|_| Error::Allocation)?;
        let code_mem = code_allocator
            .allocate(code_layout)
            .map_err(|_| Error::Allocation)?
            .cast::<u8>();
        let code_base = code_mem.as_ptr() as usize;

        // End of the previous function.
        let mut previous_end = 0;
        for function in &compiled {
            let start = offsets[&function.name];
            // SAFETY: the ranges `previous_end..start` and `start..start + function.code.len()` are
            // within the `code_len` bytes that have just been allocated, by construction of
            // `offsets`.
            unsafe {
                // Fill the padding between the functions with `int3` instructions.
                code_mem
                    .add(previous_end)
                    .write_bytes(0xcc, start - previous_end);
                code_mem.add(start).copy_from_nonoverlapping(
                    NonNull::from(&function.code[..]).cast(),
                    function.code.len(),
                );
            }
            previous_end = start + function.code.len();
        }

        // The compiled code only references other compiled functions and host functions, and
        // only through calls, as the address of the function being executed is loaded from the
        // `VmCtx`.
        for (offset, kind, target, addend) in compiled.into_iter().flat_map(|function| {
            let start = offsets[&function.name];
            function
                .relocs
                .into_iter()
                .map(move |(offset, kind, target, addend)| (start + offset, kind, target, addend))
        }) {
            let target_addr = match target {
                // Every function referenced by the compiled code has been compiled, as calls to
                // imports never reference the import itself.
                RelocTarget::Compiled(namespace, index) => {
                    (code_base + offsets[&(namespace, index)]) as i64 + addend
                }
                RelocTarget::Host(addr) => (addr as i64).wrapping_add(addend),
            };
            let at = unsafe { code_mem.as_ptr().add(offset) };
            let pc_rel = target_addr - (code_base + offset) as i64;
            match kind {
                Reloc::X86CallPCRel4 | Reloc::X86PCRel4 => {
                    let delta = i32::try_from(pc_rel).map_err(|_| Error::Compile)?;
                    unsafe { ptr::write_unaligned(at as *mut i32, delta) };
                }
                Reloc::Arm64Call => {
                    // `bl` or `b` instruction, whose 26 lowest bits are the offset divided by 4.
                    if pc_rel % 4 != 0 || !(-(1 << 27)..(1 << 27)).contains(&pc_rel) {
                        return Err(Error::Compile);
                    }
                    let imm26 = u32::try_from((pc_rel >> 2) & 0x03ff_ffff)
                        .unwrap_or_else(|_| unreachable!());
                    unsafe {
                        let inst = ptr::read_unaligned(at as *const u32);
                        ptr::write_unaligned(at as *mut u32, (inst & !0x03ff_ffff) | imm26);
                    }
                }
                Reloc::RiscvCallPlt => {
                    // `auipc` followed with `jalr`. The offset is split between the 20 bits
                    // immediate of `auipc` and the 12 bits signed immediate of `jalr`.
                    let hi20 = pc_rel.wrapping_add(0x800) >> 12;
                    let lo12 = pc_rel - (hi20 << 12);
                    if !(-(1 << 19)..(1 << 19)).contains(&hi20) {
                        return Err(Error::Compile);
                    }
                    let hi20 = u32::try_from(hi20 & 0xfffff).unwrap_or_else(|_| unreachable!());
                    let lo12 = u32::try_from(lo12 & 0xfff).unwrap_or_else(|_| unreachable!());
                    unsafe {
                        let auipc = ptr::read_unaligned(at as *const u32);
                        ptr::write_unaligned(at as *mut u32, (auipc & 0xfff) | (hi20 << 12));
                        let jalr_at = at.add(4);
                        let jalr = ptr::read_unaligned(jalr_at as *const u32);
                        ptr::write_unaligned(
                            jalr_at as *mut u32,
                            (jalr & 0x000f_ffff) | (lo12 << 20),
                        );
                    }
                }
                Reloc::Abs8 => unsafe { ptr::write_unaligned(at as *mut i64, target_addr) },
                _ => return Err(Error::Unsupported("relocation kind")),
            }
        }

        // On some architectures, such as AArch64 and RISC-V, the instruction cache isn't
        // coherent with the data cache, and must be explicitly synchronized. This is done with
        // unprivileged instructions rather than by asking the operating system.
        // See the documentation of `build` for what happens with the other CPU cores.
        #[cfg(target_arch = "aarch64")]
        // SAFETY: these instructions only perform cache maintenance, which doesn't modify the
        // content of any memory, on the cache lines of `code_mem`.
        unsafe {
            // `CTR_EL0` contains the log2 of the number of 4-bytes words in the smallest data
            // cache line (bits 16 to 19) and in the smallest instruction cache line (bits 0
            // to 3).
            let ctr_el0: u64;
            core::arch::asm!("mrs {}, ctr_el0", out(reg) ctr_el0, options(nomem, nostack, preserves_flags));
            let code_end = code_base + code_len;

            // Clean the data cache to the point of unification, so that instruction fetches
            // see the new code.
            let dcache_line = 4usize << ((ctr_el0 >> 16) & 0xf);
            let mut addr = code_base & !(dcache_line - 1);
            while addr < code_end {
                core::arch::asm!("dc cvau, {}", in(reg) addr, options(nostack, preserves_flags));
                addr += dcache_line;
            }
            core::arch::asm!("dsb ish", options(nostack, preserves_flags));

            // Invalidate the instruction cache, which is broadcast to all the cores of the
            // inner shareable domain.
            let icache_line = 4usize << (ctr_el0 & 0xf);
            let mut addr = code_base & !(icache_line - 1);
            while addr < code_end {
                core::arch::asm!("ic ivau, {}", in(reg) addr, options(nostack, preserves_flags));
                addr += icache_line;
            }
            core::arch::asm!("dsb ish", "isb", options(nostack, preserves_flags));
        }
        #[cfg(target_arch = "riscv64")]
        // SAFETY: `fence.i` only synchronizes the instruction stream of the current hart.
        unsafe {
            core::arch::asm!("fence.i", options(nostack, preserves_flags));
        }

        let func_addrs = (0..funcs.len())
            .map(|func_idx| {
                let func_idx = u32::try_from(func_idx).unwrap_or_else(|_| unreachable!());
                offsets
                    .get(&(NAMESPACE_WASM_FUNC, func_idx))
                    .map_or(0, |offset| (code_base + offset) as u64)
            })
            .collect::<Vec<u64>>();

        // Initialize the tables, now that the addresses of the functions are known.
        for (table_idx, offset, items) in elements {
            // Element segments have been checked to fit in their table when parsing them.
            let dest = &mut tables[table_idx][offset..][..items.len()];
            for (entry, item) in dest.iter_mut().zip(items) {
                *entry = match item {
                    // Every function referenced by a table has been compiled, either because it
                    // isn't an import or because it's in `wrapped_imports`.
                    Some(func_idx) => TableEntry {
                        func: (code_base + offsets[&(NAMESPACE_WASM_FUNC, func_idx)]) as u64,
                        type_id: type_ids[func_types[func_idx as usize] as usize],
                    },
                    None => TableEntry {
                        func: 0,
                        type_id: u64::MAX,
                    },
                };
            }
        }
        // Moving `tables` doesn't move the elements of the inner `Vec`s.
        let table_infos = tables
            .iter()
            .map(|table| TableInfo {
                base: table.as_ptr(),
                len: u64::try_from(table.len()).unwrap_or_else(|_| unreachable!()),
            })
            .collect::<Vec<TableInfo>>();

        let exports = exports
            .into_iter()
            .map(|(name, func_idx)| {
                let offset = *offsets
                    .get(&(NAMESPACE_WASM_FUNC, func_idx))
                    .ok_or(Error::Unsupported("re-exported import"))?;
                Ok((name, (func_idx, offset)))
            })
            .collect::<Result<BTreeMap<_, _>, Error>>()?;

        Ok(Module {
            code: code_mem,
            code_layout,
            code_allocator,
            funcs,
            imports,
            exports,
            entry_offset: offsets[&(NAMESPACE_HOST, 0)],
            exit_offset: offsets[&(NAMESPACE_HOST, 1)],
            memory_pages,
            memory_max_pages,
            memory_shared,
            globals,
            _tables: tables,
            table_infos,
            func_addrs,
            data,
            values_len,
        })
    }
}

// SAFETY: the compiled code and the tables, which the raw pointers point to, are owned by the
// `Module` and are never modified after its creation.
unsafe impl<TCodeAlloc: Allocator + Send> Send for Module<TCodeAlloc> {}
// SAFETY: see above.
unsafe impl<TCodeAlloc: Allocator + Sync> Sync for Module<TCodeAlloc> {}

impl<TCodeAlloc: Allocator> Module<TCodeAlloc> {
    /// Returns `true` if the module has a shared memory, in which case [`Instance::new_thread`]
    /// can be used.
    #[inline]
    pub fn has_shared_memory(&self) -> bool {
        self.memory_shared
    }

    /// Returns the list of imported functions, as `(module name, field name, signature)`,
    /// ordered by import index.
    pub fn imports_by_index(
        &self,
    ) -> impl ExactSizeIterator<Item = (&str, &str, FunctionSignature<'_>)> {
        // Imported functions are the first entries of `funcs`.
        self.imports
            .iter()
            .zip(&self.funcs)
            .map(|((m, n), sig)| (&m[..], &n[..], FunctionSignature { inner: sig }))
    }
}

/// Signature of a function of a [`Module`].
#[derive(Debug, Clone, Copy)]
pub struct FunctionSignature<'a> {
    inner: &'a FuncSig,
}

impl<'a> FunctionSignature<'a> {
    /// Returns the types of the parameters of the function, in order.
    pub fn params_ordered(&self) -> impl ExactSizeIterator<Item = ValueType> + 'a {
        self.inner.params.iter().map(|ty| clif_to_value_type(*ty))
    }

    /// Returns the types of the results of the function, in order.
    pub fn results_ordered(&self) -> impl ExactSizeIterator<Item = ValueType> + 'a {
        self.inner.results.iter().map(|ty| clif_to_value_type(*ty))
    }
}

/// Converts a type of a [`FuncSig`] to a [`ValueType`].
fn clif_to_value_type(ty: ir::Type) -> ValueType {
    match ty {
        types::I32 => ValueType::I32,
        types::I64 => ValueType::I64,
        types::F32 => ValueType::F32,
        types::F64 => ValueType::F64,
        // `FuncSig`s are built with `val_type`, which only produces these four types.
        _ => unreachable!(),
    }
}

impl<TCodeAlloc: Allocator> AsRef<Module<TCodeAlloc>> for Module<TCodeAlloc> {
    #[inline]
    fn as_ref(&self) -> &Module<TCodeAlloc> {
        self
    }
}

impl<TCodeAlloc: Allocator> Drop for Module<TCodeAlloc> {
    fn drop(&mut self) {
        // SAFETY: `code` was allocated with `code_allocator` and `code_layout`.
        unsafe { self.code_allocator.deallocate(self.code, self.code_layout) };
    }
}

fn build_isa() -> Result<OwnedTargetIsa, Error> {
    let mut flags = settings::builder();
    flags
        .set("opt_level", "speed")
        .map_err(|_| Error::Compile)?;
    flags.set("is_pic", "false").map_err(|_| Error::Compile)?;
    // Required by Cranelift for tail calls on some architectures, such as x86-64.
    flags
        .set("preserve_frame_pointers", "true")
        .map_err(|_| Error::Compile)?;
    // The compiled code runs on the native stack of the host. Makes sure that a function with a
    // large stack frame can't skip over the guard page of the host stack.
    flags
        .set("enable_probestack", "true")
        .map_err(|_| Error::Compile)?;
    flags
        .set("probestack_strategy", "inline")
        .map_err(|_| Error::Compile)?;
    // `HOST` is the platform the VM is being compiled for.
    let triple = target_lexicon::HOST;
    if triple.pointer_width() != Ok(target_lexicon::PointerWidth::U64)
        || triple.endianness() != Ok(target_lexicon::Endianness::Little)
    {
        return Err(Error::Unsupported("host architecture"));
    }
    cranelift_codegen::isa::lookup(triple)
        .map_err(|_| Error::Unsupported("host architecture"))?
        .finish(settings::Flags::new(flags))
        .map_err(|_| Error::Compile)
}

/// Builds the function `extern "C" fn(vmctx: *mut VmCtx, func: u64, resume_idx: u32)`
/// through which the host executes Wasm code. It calls `func`, which must be a compiled Wasm
/// function or the exit function, with `vmctx` and `resume_idx`, and returns when the compiled
/// code returns to the host.
fn build_entry_trampoline(
    func: &mut ir::Function,
    builder_ctx: &mut FunctionBuilderContext,
    frontend_config: cranelift_codegen::isa::TargetFrontendConfig,
) {
    let mut tramp_sig = Signature::new(CallConv::triple_default(&target_lexicon::HOST));
    tramp_sig.params.push(AbiParam::new(types::I64));
    tramp_sig.params.push(AbiParam::new(types::I64));
    tramp_sig.params.push(AbiParam::new(types::I32));
    func.signature = tramp_sig;

    let mut builder = FunctionBuilder::new(func, builder_ctx);
    let wasm_sig = builder.import_signature(wasm_func_signature());
    let entry = builder.create_block();
    builder.append_block_params_for_function_params(entry);
    builder.switch_to_block(entry);
    let [vmctx, callee, resume_idx] = *builder.block_params(entry) else {
        unreachable!()
    };
    builder
        .ins()
        .call_indirect(wasm_sig, callee, &[vmctx, resume_idx]);
    builder.ins().return_(&[]);
    builder.seal_all_blocks();
    builder.finalize(frontend_config);
}

/// Builds the function with the same signature as the compiled Wasm functions that the
/// function called by the host returns to. It writes [`STATUS_FINISHED`] to the [`VmCtx`], or
/// [`STATUS_TRAP_UNCAUGHT_EXCEPTION`] if the function has returned because of an exception, and
/// returns to the host.
fn build_exit_function(
    func: &mut ir::Function,
    builder_ctx: &mut FunctionBuilderContext,
    frontend_config: cranelift_codegen::isa::TargetFrontendConfig,
) {
    func.signature = wasm_func_signature();
    let mut builder = FunctionBuilder::new(func, builder_ctx);
    let entry = builder.create_block();
    builder.append_block_params_for_function_params(entry);
    builder.switch_to_block(entry);
    let [vmctx, resume_idx] = *builder.block_params(entry) else {
        unreachable!()
    };
    let finished = builder.ins().iconst(types::I32, i64::from(STATUS_FINISHED));
    let uncaught = builder
        .ins()
        .iconst(types::I32, i64::from(STATUS_TRAP_UNCAUGHT_EXCEPTION));
    // The resume index is 0 if there is no exception.
    let status = builder.ins().select(resume_idx, uncaught, finished);
    builder.ins().store(
        MemFlagsData::trusted(),
        status,
        vmctx,
        offset_of!(VmCtx, status) as i32,
    );
    builder.ins().return_(&[]);
    builder.seal_all_blocks();
    builder.finalize(frontend_config);
}

/// Declares, in the function being built, a reference to the given Wasm function.
fn import_wasm_func(builder: &mut FunctionBuilder, func_idx: u32) -> ir::FuncRef {
    let signature = builder.import_signature(wasm_func_signature());
    let name = builder
        .func
        .declare_imported_user_function(UserExternalName::new(NAMESPACE_WASM_FUNC, func_idx));
    builder.import_function(ExtFuncData {
        name: ExternalName::user(name),
        signature,
        colocated: true,
        patchable: false,
    })
}

/// Memory accessed by multiple [`Instance`]s, which might be executing in parallel.
struct SharedMemory<TMemAlloc: Allocator> {
    /// Allocated with `allocator` and `layout`.
    base: NonNull<u8>,
    /// Layout of the maximum size of the memory.
    layout: Layout,
    /// Current size in bytes of the memory. Always a multiple of [`WASM_PAGE_SIZE`], and never
    /// superior to the size of `layout`. Never decreases.
    len: AtomicU64,
    allocator: TMemAlloc,
}

// SAFETY: the content of the memory is only accessed through atomic operations or by the compiled
// code.
unsafe impl<TMemAlloc: Allocator + Send> Send for SharedMemory<TMemAlloc> {}
// SAFETY: see above.
unsafe impl<TMemAlloc: Allocator + Sync> Sync for SharedMemory<TMemAlloc> {}

impl<TMemAlloc: Allocator> Drop for SharedMemory<TMemAlloc> {
    fn drop(&mut self) {
        // SAFETY: `base` was allocated with `allocator` and `layout`.
        unsafe { self.allocator.deallocate(self.base, self.layout) };
    }
}

/// See [`Instance::memory`].
enum InstanceMemory<TMemAlloc: Allocator> {
    /// The memory is described by the `mem_base` and `mem_len` fields of the [`VmCtx`], and has been
    /// allocated with this allocator.
    Unshared(TMemAlloc),
    /// The memory might also be used by other instances.
    Shared(Arc<SharedMemory<TMemAlloc>>),
}

/// An instantiated module, with its own globals and Wasm stack, and with a memory that is only
/// shared with the instances created with [`Instance::new_thread`].
///
/// The Wasm stack has been allocated with `TStackAlloc`, and the linear memory is allocated with
/// `TMemAlloc`.
pub struct Instance<
    TModule: AsRef<Module<TCodeAlloc>>,
    TCodeAlloc: Allocator,
    TStackAlloc: Allocator,
    TMemAlloc: Allocator,
> {
    module: TModule,
    /// Obtained from `Box::into_raw`. Accessed by the compiled code, hence why it is a raw
    /// pointer.
    vmctx: *mut VmCtx,
    state: InstanceState,
    /// Wasm stack, pointed to by the `stack_base` field of `vmctx`. Its size never changes.
    stack: Box<[u64], TStackAlloc>,
    /// Linear memory.
    memory: InstanceMemory<TMemAlloc>,
    /// Exceptions that the Wasm code holds a reference to.
    exceptions: exceptions::Exceptions,
    // These fields are accessed through raw pointers in `vmctx`.
    _globals: Vec<u64>,
    _data_segments: Vec<DataSegmentInfo>,
    _values: Vec<u64>,
    _code_alloc: PhantomData<TCodeAlloc>,
}

enum InstanceState {
    /// No execution is in progress.
    Idle,
    /// The execution of `export_func` is suspended while the host executes `import`.
    Suspended { export_func: u32, import: u32 },
    /// The execution of `export_func` is suspended while the host executes `memory.grow`,
    /// `memory.atomic.wait32`, `memory.atomic.wait64`, or `memory.atomic.notify`, whose result is
    /// always an `i32`.
    SuspendedInstruction { export_func: u32 },
}

// SAFETY: the raw pointers point to data that is owned by the `Instance`, or to its module, which
// must be `Send`, or to the `SharedMemory`, whose allocator must be `Send` and `Sync`.
unsafe impl<
    TModule: AsRef<Module<TCodeAlloc>> + Send,
    TCodeAlloc: Allocator,
    TStackAlloc: Allocator + Send,
    TMemAlloc: Allocator + Send + Sync,
> Send for Instance<TModule, TCodeAlloc, TStackAlloc, TMemAlloc>
{
}

impl<
    TModule: AsRef<Module<TCodeAlloc>>,
    TCodeAlloc: Allocator,
    TStackAlloc: Allocator,
    TMemAlloc: Allocator,
> Instance<TModule, TCodeAlloc, TStackAlloc, TMemAlloc>
{
    /// Instantiates the given module. `stack` is used as its Wasm stack, and its linear memory
    /// is allocated with `memory_allocator`.
    ///
    /// The size of the Wasm stack never changes. When the frames of the Wasm functions being
    /// executed don't fit in it, the execution traps with [`Trap::StackOverflow`]. The initial
    /// content of `stack` is irrelevant.
    ///
    /// The linear memory is allocated with [`Allocator::allocate_zeroed`], and
    /// [`Instance::grow_memory`] calls [`Allocator::grow_zeroed`]. If the memory of the module is
    /// shared, its maximum size is allocated immediately, and never grows.
    pub fn new(
        module: TModule,
        stack: Box<[u64], TStackAlloc>,
        memory_allocator: TMemAlloc,
    ) -> Result<Self, Error> {
        let module_ref = module.as_ref();
        let mem_len = module_ref.memory_pages.unwrap_or(0) * WASM_PAGE_SIZE;
        let mem_layout = usize::try_from(if module_ref.memory_shared {
            module_ref.memory_max_pages * WASM_PAGE_SIZE
        } else {
            mem_len
        })
        .ok()
        .and_then(|size| Layout::from_size_align(size, MEMORY_ALIGN).ok())
        .ok_or(Error::Allocation)?;
        let memory = memory_allocator
            .allocate_zeroed(mem_layout)
            .map_err(|_| Error::Allocation)?
            .cast::<u8>();
        // SAFETY: `memory` was just allocated with `mem_layout`, whose size is at least `mem_len`,
        // and is only accessed through this slice until the end of the loop below.
        let memory_slice = unsafe {
            slice::from_raw_parts_mut(
                memory.as_ptr(),
                usize::try_from(mem_len).unwrap_or_else(|_| unreachable!()),
            )
        };
        for (offset, bytes) in module_ref
            .data
            .iter()
            .filter_map(|(offset, bytes)| offset.map(|offset| (offset, bytes)))
        {
            // The validator doesn't check that data segments fit in the memory.
            let Some(dest) = usize::try_from(offset)
                .ok()
                .and_then(|start| memory_slice.get_mut(start..)?.get_mut(..bytes.len()))
            else {
                // SAFETY: `memory` was allocated with `memory_allocator` and `mem_layout`.
                unsafe { memory_allocator.deallocate(memory, mem_layout) };
                return Err(Error::Unsupported("out-of-bounds data segment"));
            };
            dest.copy_from_slice(bytes);
        }

        if module_ref.memory_shared {
            return Ok(Self::with_memory(
                module,
                stack,
                memory,
                0,
                InstanceMemory::Shared(Arc::new(SharedMemory {
                    base: memory,
                    layout: mem_layout,
                    len: AtomicU64::new(mem_len),
                    allocator: memory_allocator,
                })),
            ));
        }
        Ok(Self::with_memory(
            module,
            stack,
            memory,
            mem_len,
            InstanceMemory::Unshared(memory_allocator),
        ))
    }

    /// Creates an instance of the same module that shares its memory with this instance. `stack` is
    /// used as its Wasm stack. The globals are set to their initial value, and aren't shared.
    ///
    /// Returns an error if the memory of the module isn't shared.
    pub fn new_thread(&self, stack: Box<[u64], TStackAlloc>) -> Result<Self, Error>
    where
        TModule: Clone,
    {
        let InstanceMemory::Shared(memory) = &self.memory else {
            return Err(Error::MemoryNotShared);
        };
        Ok(Self::with_memory(
            self.module.clone(),
            stack,
            memory.base,
            0,
            InstanceMemory::Shared(Arc::clone(memory)),
        ))
    }

    /// Common implementation of [`Instance::new`] and [`Instance::new_thread`]. `mem_base` and
    /// `mem_len` are the values of the fields of the [`VmCtx`], and must match `memory`.
    fn with_memory(
        module: TModule,
        mut stack: Box<[u64], TStackAlloc>,
        mem_base: NonNull<u8>,
        mem_len: u64,
        memory: InstanceMemory<TMemAlloc>,
    ) -> Self {
        let module_ref = module.as_ref();
        let mut globals = module_ref
            .globals
            .iter()
            .map(|g| match *g {
                Value::I32(v) => u64::from(v as u32),
                Value::I64(v) => v as u64,
                Value::F32(v) => u64::from(v),
                Value::F64(v) => v,
            })
            .collect::<Vec<u64>>();

        let mut values = vec![0u64; module_ref.values_len];

        // Active segments are dropped once the memory has been initialized.
        let mut data_segments = module_ref
            .data
            .iter()
            .map(|(offset, bytes)| DataSegmentInfo {
                base: bytes.as_ptr(),
                len: if offset.is_none() {
                    u64::try_from(bytes.len()).unwrap_or_else(|_| unreachable!())
                } else {
                    0
                },
            })
            .collect::<Vec<DataSegmentInfo>>();

        let vmctx = Box::into_raw(Box::new(VmCtx {
            mem_base,
            mem_len,
            // Moving `memory` doesn't move the content of the `Arc`.
            shared_mem_len: match &memory {
                InstanceMemory::Shared(memory) => NonNull::from(&memory.len),
                InstanceMemory::Unshared(_) => NonNull::dangling(),
            },
            mem_max_pages: module_ref.memory_max_pages,
            globals: globals.as_mut_ptr(),
            values: values.as_mut_ptr(),
            tables: module_ref.table_infos.as_ptr(),
            data_segments: data_segments.as_mut_ptr(),
            func_addrs: module_ref.func_addrs.as_ptr(),
            stack_base: stack.as_mut_ptr(),
            // The size in bytes of a slice always fits in an `isize`.
            stack_len: u64::try_from(stack.len() * 8).unwrap_or_else(|_| unreachable!()),
            fp: 0,
            resume_fn: 0,
            resume_idx: 0,
            status: STATUS_FINISHED,
            import_idx: 0,
            exception_tag: 0,
            exception_len: 0,
            exception_ref: 0,
            stack_top: 0,
        }));

        Instance {
            module,
            vmctx,
            state: InstanceState::Idle,
            stack,
            memory,
            exceptions: exceptions::Exceptions::new(),
            _globals: globals,
            _data_segments: data_segments,
            _values: values,
            _code_alloc: PhantomData,
        }
    }

    /// Returns the module passed to [`Instance::new`].
    #[inline]
    pub fn module(&self) -> &TModule {
        &self.module
    }

    /// Reads `len` bytes of the linear memory starting at `address`. Returns `None` if the range
    /// is out of bounds.
    ///
    /// The bytes are copied only if the memory is shared. If other threads are writing to this
    /// range at the same time, each byte is either the old or the new one.
    ///
    /// As the memory can only grow, a range that is within bounds always stays within bounds.
    pub fn read_memory(&self, address: u32, len: u32) -> Option<Cow<'_, [u8]>> {
        let range = self.memory_range(address, len)?;
        if let InstanceMemory::Unshared(_) = self.memory {
            // SAFETY: the range is within the bounds of the memory, which is initialized. The Wasm
            // code isn't running and the memory can't be modified, grown or freed while the
            // returned slice is alive, as `self` is borrowed.
            return Some(Cow::Borrowed(unsafe { range.as_ref() }));
        }
        // TODO: copying one byte at a time is slow
        Some(Cow::Owned(
            // SAFETY: the range is within the bounds of the memory, and a shared memory is only
            // accessed through atomic operations or by the compiled code.
            unsafe { &*(range.as_ptr() as *const [AtomicU8]) }
                .iter()
                .map(|byte| byte.load(Ordering::Relaxed))
                .collect::<Vec<_>>(),
        ))
    }

    /// Returns `true` if the `len` bytes of the linear memory starting at `address` are within
    /// bounds.
    #[inline]
    pub fn is_in_bounds(&self, address: u32, len: u32) -> bool {
        self.memory_range(address, len).is_some()
    }

    /// Writes `data` to the linear memory starting at `address`. Returns `None` and doesn't write
    /// anything if the range is out of bounds.
    pub fn write_memory(&mut self, address: u32, data: &[u8]) -> Option<()> {
        let mut range = self.memory_range(address, u32::try_from(data.len()).ok()?)?;
        if let InstanceMemory::Unshared(_) = self.memory {
            // SAFETY: the range is within the bounds of the memory, which is initialized. The Wasm
            // code isn't running and the memory can't be accessed by anything else, as `self` is
            // borrowed mutably.
            unsafe { range.as_mut() }.copy_from_slice(data);
            return Some(());
        }
        // SAFETY: the range is within the bounds of the memory, and a shared memory is only
        // accessed through atomic operations or by the compiled code.
        let range = unsafe { &*(range.as_ptr() as *const [AtomicU8]) };
        for (destination, byte) in range.iter().zip(data) {
            destination.store(*byte, Ordering::Relaxed);
        }
        Some(())
    }

    /// Atomically reads the value at the given address of the linear memory. The value has the same
    /// type as `like`, which must be a [`Value::I32`] or [`Value::I64`]. Returns `None` if the
    /// address is out of bounds or isn't a multiple of the size of the value, or if `like` has
    /// another type.
    ///
    /// See [`RunOutcome::AtomicWait`].
    pub fn atomic_load(&self, address: u32, like: Value) -> Option<Value> {
        // The start of the memory is aligned on `MEMORY_ALIGN`, thus it is enough to check the
        // alignment of the native address.
        match like {
            Value::I32(_) => {
                let ptr = self.memory_range(address, 4)?.cast::<AtomicU32>();
                if !ptr.is_aligned() {
                    return None;
                }
                // SAFETY: the pointer is aligned and within the bounds of the memory.
                let value = unsafe { ptr.as_ref() }.load(Ordering::SeqCst);
                Some(Value::I32(value.cast_signed()))
            }
            Value::I64(_) => {
                let ptr = self.memory_range(address, 8)?.cast::<AtomicU64>();
                if !ptr.is_aligned() {
                    return None;
                }
                // SAFETY: the pointer is aligned and within the bounds of the memory.
                let value = unsafe { ptr.as_ref() }.load(Ordering::SeqCst);
                Some(Value::I64(value.cast_signed()))
            }
            Value::F32(_) | Value::F64(_) => None,
        }
    }

    /// Returns the native location of the given range of the linear memory, or `None` if it is out
    /// of bounds.
    fn memory_range(&self, address: u32, len: u32) -> Option<NonNull<[u8]>> {
        // SAFETY: `vmctx` is valid for as long as `self` is alive, and the Wasm code that accesses
        // it isn't running, as `self` is borrowed.
        let vmctx = unsafe { &*self.vmctx };
        let mem_len = match &self.memory {
            InstanceMemory::Unshared(_) => vmctx.mem_len,
            InstanceMemory::Shared(memory) => memory.len.load(Ordering::SeqCst),
        };
        // Can't overflow, as both numbers fit in 32 bits.
        if u64::from(address) + u64::from(len) > mem_len {
            return None;
        }
        // The VM only supports 64-bit architectures.
        let address = usize::try_from(address).unwrap_or_else(|_| unreachable!());
        let len = usize::try_from(len).unwrap_or_else(|_| unreachable!());
        // SAFETY: `mem_base` points to an allocation of at least `mem_len` bytes.
        let start = unsafe { vmctx.mem_base.add(address) };
        Some(NonNull::slice_from_raw_parts(start, len))
    }

    /// Starts executing the exported function with the given name.
    ///
    /// If the execution of a previous call is suspended, it is discarded.
    ///
    /// Returns [`Trap::StackOverflow`] if the Wasm stack is too small to hold even the header of
    /// the frame of the called function.
    pub fn call(&mut self, export: &str, args: &[Value]) -> Result<RunOutcome, Error> {
        let module = self.module.as_ref();
        let (func_idx, offset) = *module.exports.get(export).ok_or(Error::NoSuchExport)?;
        self.write_values(&module.funcs[func_idx as usize].params, args)?;
        self.state = InstanceState::Idle;
        // References can only be found in the Wasm stack, which is now empty.
        self.exceptions.clear();
        let code_base = module.code.as_ptr().addr() as u64;
        let exit_fn = code_base + module.exit_offset as u64;

        // The frame of the called function starts at the beginning of the Wasm stack. Its
        // header makes the function return to the exit function.
        let [header_exit_fn, header_resume_idx, header_caller_fp, ..] = &mut self.stack[..] else {
            return Err(Error::Trap(Trap::StackOverflow));
        };
        *header_exit_fn = exit_fn;
        *header_resume_idx = 0;
        *header_caller_fp = 0;
        // SAFETY: the Wasm code isn't running, as `self` is borrowed mutably.
        unsafe {
            (*self.vmctx).fp = 0;
            (*self.vmctx).resume_fn = code_base + offset as u64;
            (*self.vmctx).resume_idx = 0;
        }

        self.run(func_idx)
    }

    /// Resumes the execution suspended in a call to an import or in an instruction implemented by
    /// the host, such as `memory.grow`, passing the given return value of that import or
    /// instruction. `result` must be `None` if the import has no result, and must be a
    /// [`Value::I32`] in the case of an instruction.
    pub fn resume(&mut self, result: Option<Value>) -> Result<RunOutcome, Error> {
        match self.state {
            InstanceState::Idle => Err(Error::NotSuspended),
            InstanceState::Suspended {
                export_func,
                import,
            } => {
                let module = self.module.as_ref();
                self.write_values(&module.funcs[import as usize].results, result.as_slice())?;
                self.run(export_func)
            }
            InstanceState::SuspendedInstruction { export_func } => {
                self.write_values(&[types::I32], result.as_slice())?;
                self.run(export_func)
            }
        }
    }

    /// Grows the linear memory by `delta` pages, and returns the number of pages before the
    /// growth.
    ///
    /// The memory is grown with [`Allocator::grow_zeroed`], meaning that its content might be
    /// moved, except if the memory is shared, in which case it has already been allocated and only
    /// its size changes, for all the threads. Returns `None` and leaves the memory untouched if the new number of pages would
    /// exceed the maximum allowed by the module, or if the allocation fails.
    ///
    /// This is typically called after a [`RunOutcome::MemoryGrow`], but can be called at any
    /// time, including while the execution is suspended in a call to an import.
    pub fn grow_memory(&mut self, delta: u32) -> Option<u32> {
        if let InstanceMemory::Shared(memory) = &self.memory {
            // Can't overflow, as the size is at most 65536 pages, and `delta` fits in 32 bits.
            let added_len = u64::from(delta) * WASM_PAGE_SIZE;
            let old_len = memory
                .len
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |len| {
                    let new_len = len + added_len;
                    usize::try_from(new_len)
                        .is_ok_and(|new_len| new_len <= memory.layout.size())
                        .then_some(new_len)
                })
                .ok()?;
            // There are at most 65536 pages.
            return Some(
                u32::try_from(old_len / WASM_PAGE_SIZE).unwrap_or_else(|_| unreachable!()),
            );
        }
        let InstanceMemory::Unshared(memory_allocator) = &self.memory else {
            unreachable!()
        };

        // SAFETY: the Wasm code isn't running, as `self` is borrowed mutably.
        let vmctx = unsafe { &mut *self.vmctx };
        let old_len = vmctx.mem_len;
        let old_pages = old_len / WASM_PAGE_SIZE;
        // `mem_max_pages` is at most 65536, as checked by the validator, hence the number of
        // pages always fits in a `u32`.
        let old_pages_u32 = u32::try_from(old_pages).unwrap_or_else(|_| unreachable!());
        // Can't overflow, as both numbers fit in 32 bits.
        let new_pages = old_pages + u64::from(delta);
        if new_pages > vmctx.mem_max_pages {
            return None;
        }
        if delta == 0 {
            return Some(old_pages_u32);
        }

        let new_len = new_pages * WASM_PAGE_SIZE;
        let new_layout = usize::try_from(new_len)
            .ok()
            .and_then(|size| Layout::from_size_align(size, MEMORY_ALIGN).ok())?;
        // The current memory has been successfully allocated with this layout.
        let old_layout = Layout::from_size_align(
            usize::try_from(old_len).unwrap_or_else(|_| unreachable!()),
            MEMORY_ALIGN,
        )
        .unwrap_or_else(|_| unreachable!());

        // SAFETY: `mem_base` was allocated with `memory_allocator` and `old_layout`, and
        // `new_layout` is larger than `old_layout`.
        let new_memory =
            unsafe { memory_allocator.grow_zeroed(vmctx.mem_base, old_layout, new_layout) }.ok()?;
        vmctx.mem_base = new_memory.cast::<u8>();
        vmctx.mem_len = new_len;
        Some(old_pages_u32)
    }

    /// Executes the Wasm code starting at the `resume_fn` and `resume_idx` of the [`VmCtx`],
    /// and returns when the execution of `export_func` finishes, gets suspended, or traps.
    fn run(&mut self, export_func: u32) -> Result<RunOutcome, Error> {
        let vmctx = self.vmctx;
        // SAFETY: the entry trampoline is a function with this signature, and doesn't unwind.
        let entry = unsafe {
            let module = self.module.as_ref();
            mem::transmute::<*const u8, unsafe extern "C" fn(*mut VmCtx, u64, u32)>(
                module.code.add(module.entry_offset).as_ptr(),
            )
        };

        // SAFETY: `resume_fn` and `resume_idx` designate a location where the execution
        // can continue, as they have been written either by `Instance::call` or by the
        // compiled code before it returned to the host with a status other than finished
        // or a trap. `self.state` tracks whether this is the case.
        // The Wasm stack and the `VmCtx` outlive the execution.
        let mut status = unsafe {
            entry(vmctx, (*vmctx).resume_fn, (*vmctx).resume_idx);
            (*vmctx).status
        };

        // Store and load exceptions, then continue the execution.
        while status == STATUS_YIELDED
            && let import_idx @ (IMPORT_IDX_STORE_EXCEPTION | IMPORT_IDX_LOAD_EXCEPTION) =
                unsafe { (*vmctx).import_idx }
        {
            // SAFETY: the Wasm code isn't running.
            let vmctx_ref = unsafe { &mut *vmctx };
            // SAFETY: same. The buffer always has a length of `values_len`.
            let values = unsafe {
                slice::from_raw_parts_mut(vmctx_ref.values, self.module.as_ref().values_len)
            };
            if import_idx == IMPORT_IDX_STORE_EXCEPTION {
                let len =
                    usize::try_from(vmctx_ref.exception_len).unwrap_or_else(|_| unreachable!());
                let stack_top =
                    usize::try_from(vmctx_ref.stack_top / 8).unwrap_or_else(|_| unreachable!());
                let Some(reference) = self.exceptions.insert(
                    vmctx_ref.exception_tag,
                    &values[..len],
                    &self.stack[..stack_top],
                ) else {
                    self.state = InstanceState::Idle;
                    return Err(Error::Trap(Trap::TooManyExceptions));
                };
                vmctx_ref.exception_ref = reference;
            } else {
                // The validation guarantees that references are never modified by the Wasm code,
                // and the exceptions whose reference is in the Wasm stack are never removed.
                let Some((tag, exception_values)) = self.exceptions.get(vmctx_ref.exception_ref)
                else {
                    unreachable!()
                };
                values[..exception_values.len()].copy_from_slice(exception_values);
                vmctx_ref.exception_tag = tag;
                vmctx_ref.exception_len =
                    u32::try_from(exception_values.len()).unwrap_or_else(|_| unreachable!());
            }
            // SAFETY: see above.
            status = unsafe {
                entry(vmctx, (*vmctx).resume_fn, (*vmctx).resume_idx);
                (*vmctx).status
            };
        }

        let trap = match status {
            STATUS_FINISHED => {
                self.state = InstanceState::Idle;
                return Ok(RunOutcome::Return(self.read_values(
                    &self.module.as_ref().funcs[export_func as usize].results,
                )));
            }
            STATUS_YIELDED if unsafe { (*vmctx).import_idx } == IMPORT_IDX_MEMORY_GROW => {
                self.state = InstanceState::SuspendedInstruction { export_func };
                // The compiled code has written the zero-extended delta to the first slot
                // of the values buffer, which always has at least one slot.
                let raw_delta = unsafe { (*vmctx).values.read() };
                return Ok(RunOutcome::MemoryGrow {
                    delta: u32::try_from(raw_delta).unwrap_or_else(|_| unreachable!()),
                });
            }
            STATUS_YIELDED
                if let import_idx @ (IMPORT_IDX_ATOMIC_WAIT32
                | IMPORT_IDX_ATOMIC_WAIT64
                | IMPORT_IDX_ATOMIC_NOTIFY) = unsafe { (*vmctx).import_idx } =>
            {
                self.state = InstanceState::SuspendedInstruction { export_func };
                // The compiled code has written the parameters to the values buffer, which always
                // has at least three slots. 32-bits values are in the lowest bits of the slot, while
                // the highest bits are unspecified.
                return Ok(if import_idx == IMPORT_IDX_ATOMIC_NOTIFY {
                    let [Value::I32(address), Value::I32(count)] =
                        self.read_values::<ArrayVec<_, 2>>(&[types::I32, types::I32])[..]
                    else {
                        unreachable!()
                    };
                    RunOutcome::AtomicNotify {
                        address: address.cast_unsigned(),
                        count: count.cast_unsigned(),
                    }
                } else {
                    let expected_ty = if import_idx == IMPORT_IDX_ATOMIC_WAIT32 {
                        types::I32
                    } else {
                        types::I64
                    };
                    let [Value::I32(address), expected, Value::I64(timeout)] = self
                        .read_values::<ArrayVec<_, 3>>(&[types::I32, expected_ty, types::I64])[..]
                    else {
                        unreachable!()
                    };
                    RunOutcome::AtomicWait {
                        address: address.cast_unsigned(),
                        expected,
                        timeout,
                    }
                });
            }
            STATUS_YIELDED => {
                let import = unsafe { (*vmctx).import_idx };
                self.state = InstanceState::Suspended {
                    export_func,
                    import,
                };
                return Ok(RunOutcome::ImportCall {
                    import,
                    // `Builder::build` checks that all imports have at most four
                    // parameters.
                    args: self.read_values(&self.module.as_ref().funcs[import as usize].params),
                });
            }
            STATUS_TRAP_STACK_OVERFLOW => Trap::StackOverflow,
            STATUS_TRAP_UNREACHABLE => Trap::Unreachable,
            STATUS_TRAP_OUT_OF_BOUNDS => Trap::OutOfBounds,
            STATUS_TRAP_DIVISION_BY_ZERO => Trap::DivisionByZero,
            STATUS_TRAP_INTEGER_OVERFLOW => Trap::IntegerOverflow,
            STATUS_TRAP_TABLE_OUT_OF_BOUNDS => Trap::TableOutOfBounds,
            STATUS_TRAP_INDIRECT_CALL_TO_NULL => Trap::IndirectCallToNull,
            STATUS_TRAP_BAD_SIGNATURE => Trap::BadSignature,
            STATUS_TRAP_INVALID_CONVERSION => Trap::InvalidConversionToInteger,
            STATUS_TRAP_UNALIGNED_ATOMIC => Trap::UnalignedAtomic,
            STATUS_TRAP_WAIT_ON_UNSHARED_MEMORY => Trap::WaitOnUnsharedMemory,
            STATUS_TRAP_UNCAUGHT_EXCEPTION => Trap::UncaughtException,
            STATUS_TRAP_NULL_EXCEPTION => Trap::NullExceptionReference,
            // The compiled code only writes the values above.
            _ => unreachable!(),
        };
        self.state = InstanceState::Idle;
        Err(Error::Trap(trap))
    }

    /// Writes the given values to the buffer shared with the Wasm code, after checking that
    /// they match the given types.
    fn write_values(&self, tys: &[ir::Type], values: &[Value]) -> Result<(), Error> {
        if values.len() != tys.len() {
            return Err(Error::BadArgs);
        }
        for (i, (value, ty)) in values.iter().zip(tys).enumerate() {
            let raw = match (*value, *ty) {
                (Value::I32(v), types::I32) => u64::from(v as u32),
                (Value::I64(v), types::I64) => v as u64,
                (Value::F32(v), types::F32) => u64::from(v),
                (Value::F64(v), types::F64) => v,
                _ => return Err(Error::BadArgs),
            };
            // `values_len` is at least the number of parameters and results of every function.
            unsafe { (*self.vmctx).values.add(i).write(raw) };
        }
        Ok(())
    }

    /// Reads values of the given types from the buffer shared with the Wasm code.
    ///
    /// # Panic
    ///
    /// Panics if `T` can't hold as many values as there are types, such as an [`ArrayVec`]
    /// that is too small.
    fn read_values<T: FromIterator<Value>>(&self, tys: &[ir::Type]) -> T {
        tys.iter()
            .enumerate()
            .map(|(i, ty)| {
                // `values_len` is at least the number of parameters and results of every
                // function.
                let raw = unsafe { (*self.vmctx).values.add(i).read() };
                // 32-bits values are in the lowest bits of the slot, while the highest bits are
                // unspecified.
                match *ty {
                    types::I32 => Value::I32(raw as u32 as i32),
                    types::I64 => Value::I64(raw as i64),
                    types::F32 => Value::F32(raw as u32),
                    // `FuncSig`s are built with `val_type`, which only produces these four
                    // types.
                    _ => Value::F64(raw),
                }
            })
            .collect::<T>()
    }
}

impl<
    TModule: AsRef<Module<TCodeAlloc>>,
    TCodeAlloc: Allocator,
    TStackAlloc: Allocator,
    TMemAlloc: Allocator,
> Drop for Instance<TModule, TCodeAlloc, TStackAlloc, TMemAlloc>
{
    fn drop(&mut self) {
        // The Wasm stack only contains plain numbers, so a suspended execution can simply be
        // discarded.
        let vmctx = unsafe { Box::from_raw(self.vmctx) };
        // If the memory is shared, it is freed when the last thread is destroyed.
        let InstanceMemory::Unshared(memory_allocator) = &self.memory else {
            return;
        };
        // The memory was successfully allocated or grown with this layout.
        let mem_layout = Layout::from_size_align(
            usize::try_from(vmctx.mem_len).unwrap_or_else(|_| unreachable!()),
            MEMORY_ALIGN,
        )
        .unwrap_or_else(|_| unreachable!());
        // SAFETY: `mem_base` was allocated with `memory_allocator` and `mem_layout`.
        unsafe { memory_allocator.deallocate(vmctx.mem_base, mem_layout) };
    }
}

/// Entry in the control stack of the translator.
struct Frame {
    kind: FrameKind,
    /// Block that follows the construct. Its parameters are the results of the construct.
    dest: ir::Block,
    /// Whether `dest` is reachable (through a branch or fallthrough).
    dest_reached: bool,
    num_params: usize,
    num_results: usize,
    /// Height of the operand stack at the start of the construct, excluding its parameters.
    height: usize,
}

enum FrameKind {
    Block,
    Loop {
        header: ir::Block,
    },
    If {
        else_block: ir::Block,
        else_seen: bool,
        /// Parameters of the `if`, to restore when entering the `else` branch.
        params: Vec<ir::Value>,
    },
    TryTable {
        catches: Vec<wasmparser::Catch>,
        /// Block to jump to when an exception is thrown within the construct, after having written
        /// it to the [`VmCtx`]. All the variables of [`Translator::stack_vars`] up to the height
        /// of the construct, and all the locals of `live_locals`, must have been assigned. Filled
        /// when reaching the end of the construct.
        handler: ir::Block,
        /// Whether `handler` is reachable.
        handler_reached: bool,
        /// Locals that might be read after an exception has been caught. Same format as
        /// [`Translator::live_locals`].
        live_locals: Option<liveness::LocalsSet>,
    },
    /// Construct found in unreachable code. Only used for keeping track of nesting.
    Dead,
}

/// Translates the body of a single Wasm function into Cranelift IR.
///
/// See the module-level documentation for an explanation of the generated code.
///
/// [`Translator::translate_start`] must be called first, then [`Translator::translate_op`]
/// with every operator of the function, then [`Translator::finish`].
struct Translator<'a> {
    builder: FunctionBuilder<'a>,
    types: &'a [FuncSig],
    /// Identifier of the signature of each entry of `types`. See [`TableEntry::type_id`].
    type_ids: &'a [u64],
    /// Index in `types` of the type of each tag.
    tags: &'a [u32],
    funcs: &'a [FuncSig],
    /// Number of imported functions, which are the first entries of `funcs`.
    num_imports: usize,
    globals: &'a [Value],
    /// `true` if the memory is shared.
    memory_shared: bool,
    func_idx: usize,
    /// Entry block of the function. Filled by [`Translator::finish`] with a `br_table` that
    /// jumps to the entry of `resume_blocks` designated by the resume index.
    entry: ir::Block,
    /// First parameter of the function.
    vmctx: ir::Value,
    /// Blocks where the execution starts, indexed by resume index.
    resume_blocks: Vec<ir::Block>,
    /// For the call sites located in a `try_table`, block where the execution starts if the callee has
    /// thrown an exception. Indexed by resume index.
    exception_blocks: BTreeMap<u32, ir::Block>,
    /// Block that returns to the caller because of an exception, if it is used. Filled by
    /// [`Translator::finish`].
    rethrow_block: Option<ir::Block>,
    /// Offset in bytes of the frame of the function within the Wasm stack.
    fp_var: Variable,
    /// Address of the frame of the function. Must be computed again after every call, as the
    /// Wasm stack might move.
    frame_var: Variable,
    /// Instructions that are `iconst`s whose value must be replaced with the size in bytes of
    /// the frame of the function, which is only known at the end of the translation.
    frame_size_insts: Vec<ir::Inst>,
    /// Maximum height of the operand stack saved in the frame at a call site.
    max_saved_stack: usize,
    /// Block that writes the given `STATUS_TRAP_*` constant to the `VmCtx` and returns to the
    /// host. Filled by [`Translator::finish`].
    trap_blocks: Vec<(u32, ir::Block)>,
    /// Signature returned by [`wasm_func_signature`].
    wasm_sig: ir::SigRef,
    /// Each local and its type, parameters first. The variable is `None` if the value of the local
    /// is always in the frame of the function, in the slot where it would otherwise be saved.
    locals: Vec<(Option<Variable>, ir::Type)>,
    /// Locals that might be read after the operator being translated before being overwritten, and
    /// that must thus be saved in the frame. If `None`, all the locals are saved.
    live_locals: Option<liveness::LocalsSet>,
    stack: Vec<ir::Value>,
    /// Variables backing the first entries of `stack`.
    ///
    /// The entries of `stack` that are below the height of a control construct can't simply
    /// be `ir::Value`s, as a call within the construct reloads them from the frame in a resume
    /// block, and the reloaded values don't dominate the code that follows the construct, nor
    /// the `else` branch, nor the loop header. For this reason, when a construct starts, all
    /// the entries below its height are assigned a variable, and the corresponding entries of
    /// `stack` are updated with [`FunctionBuilder::use_var`] whenever the translation switches
    /// to a block that isn't dominated by the previous one, which happens on `loop`, `else`,
    /// `end`, and when catching an exception.
    ///
    /// Its length is always equal to the height of the innermost frame, not counting the
    /// frames found in unreachable code.
    stack_vars: Vec<Variable>,
    frames: Vec<Frame>,
    reachable: bool,
    func_refs: BTreeMap<u32, ir::FuncRef>,
}

impl<'a> Translator<'a> {
    fn new(
        mut builder: FunctionBuilder<'a>,
        types: &'a [FuncSig],
        type_ids: &'a [u64],
        tags: &'a [u32],
        funcs: &'a [FuncSig],
        num_imports: usize,
        globals: &'a [Value],
        memory_shared: bool,
        func_idx: usize,
    ) -> Self {
        // The entry block is only filled at the end, but must be the first block of the
        // layout.
        let entry = builder.create_block();
        builder.append_block_params_for_function_params(entry);
        builder.func.layout.append_block(entry);
        let vmctx = builder.block_params(entry)[0];

        let wasm_sig = builder.import_signature(wasm_func_signature());
        let fp_var = builder.declare_var(types::I64);
        let frame_var = builder.declare_var(types::I64);

        Translator {
            builder,
            types,
            type_ids,
            tags,
            funcs,
            num_imports,
            globals,
            memory_shared,
            func_idx,
            entry,
            vmctx,
            resume_blocks: Vec::new(),
            exception_blocks: BTreeMap::new(),
            rethrow_block: None,
            fp_var,
            frame_var,
            frame_size_insts: Vec::new(),
            max_saved_stack: 0,
            trap_blocks: Vec::new(),
            wasm_sig,
            locals: Vec::new(),
            live_locals: None,
            stack: Vec::new(),
            stack_vars: Vec::new(),
            frames: Vec::new(),
            reachable: true,
            func_refs: BTreeMap::new(),
        }
    }

    /// Generates the code executed when the function starts, which checks that the frame fits
    /// in the Wasm stack, and initializes the locals. `local_types` contains the type of each
    /// declared local, not including the parameters. For each local, including the parameters,
    /// `in_frame` contains `true` if its value must always be in the frame.
    fn translate_start(&mut self, local_types: &[ir::Type], in_frame: &[bool]) {
        let start = self.builder.create_block();
        self.resume_blocks.push(start);
        self.builder.switch_to_block(start);
        self.load_frame();

        // Check that the frame of the function, plus the header of the frame of a callee, fit
        // in the Wasm stack. If not, trap.
        // TODO: functions that don't call any Wasm function (leaf functions) don't need this
        // check, as their header has been written by the caller, which has already checked
        // that it fits, and they don't save anything in their frame
        let fp = self.builder.use_var(self.fp_var);
        let frame_size = self.builder.ins().iconst(types::I64, 0);
        self.frame_size_insts
            .push(self.builder.func.dfg.value_def(frame_size).unwrap_inst());
        let frame_end = self.builder.ins().iadd(fp, frame_size);
        let needed = self
            .builder
            .ins()
            .iadd_imm_u(frame_end, (FRAME_HEADER_SLOTS * 8) as i64);
        let stack_len = self.vmctx_load(offset_of!(VmCtx, stack_len));
        let too_small = self
            .builder
            .ins()
            .icmp(IntCC::UnsignedGreaterThan, needed, stack_len);
        self.trap_if(too_small, STATUS_TRAP_STACK_OVERFLOW);

        // Parameters, passed through the values buffer.
        let funcs = self.funcs;
        let sig = &funcs[self.func_idx];
        if !sig.params.is_empty() {
            let values = self.vmctx_load(offset_of!(VmCtx, values));
            for (i, ty) in sig.params.iter().enumerate() {
                // `values_len` is at least the number of parameters and results of every
                // function.
                let val =
                    self.builder
                        .ins()
                        .load(*ty, MemFlagsData::trusted(), values, (i * 8) as i32);
                let var = (!in_frame[i]).then(|| self.builder.declare_var(*ty));
                self.locals.push((var, *ty));
                self.set_local(i, val);
            }
        }

        // Declared locals, initialized to zero.
        for ty in local_types {
            let zero = match *ty {
                types::F32 => self.builder.ins().f32const(Ieee32::with_bits(0)),
                types::F64 => self.builder.ins().f64const(Ieee64::with_bits(0)),
                _ => self.builder.ins().iconst(*ty, 0),
            };
            let index = self.locals.len();
            let var = (!in_frame[index]).then(|| self.builder.declare_var(*ty));
            self.locals.push((var, *ty));
            self.set_local(index, zero);
        }

        // Frame of the function body itself. Its destination is the return block.
        let results = sig.results.clone();
        let ret_block = self.create_block_with_params(&results);
        self.frames.push(Frame {
            kind: FrameKind::Block,
            dest: ret_block,
            dest_reached: false,
            num_params: 0,
            num_results: results.len(),
            height: 0,
        });
    }

    /// Finishes the translation, after the final `end` of the function has been translated.
    fn finish(&mut self) {
        // The final `end` has switched to the return block.
        if self.reachable {
            let n = self.funcs[self.func_idx].results.len();
            let results = self.stack.split_off(self.stack.len() - n);
            self.emit_return(&results);
        }

        for (status, block) in mem::take(&mut self.trap_blocks) {
            self.builder.switch_to_block(block);
            let status = self.builder.ins().iconst(types::I32, i64::from(status));
            self.builder.ins().store(
                MemFlagsData::trusted(),
                status,
                self.vmctx,
                offset_of!(VmCtx, status) as i32,
            );
            self.builder.ins().return_(&[]);
        }

        // Resume indices are always valid, hence why the default target only matters if the callee
        // has thrown an exception, which can't happen if there is no tag.
        let mut default_target = self.resume_blocks[0];
        if !self.tags.is_empty() {
            let resume_idx = self.builder.block_params(self.entry)[1];
            default_target = self.builder.create_block();
            self.builder.set_cold_block(default_target);
            self.builder.switch_to_block(default_target);
            let not_caught = if self.exception_blocks.is_empty() {
                default_target
            } else {
                let not_caught = self.builder.create_block();
                self.builder.set_cold_block(not_caught);
                let resume_idx = self
                    .builder
                    .ins()
                    .band_imm_u(resume_idx, i64::from(RESUME_IDX_EXCEPTION - 1));
                let pool = &mut self.builder.func.dfg.value_lists;
                let targets = (0..)
                    .take(self.resume_blocks.len())
                    .map(|idx| {
                        let block = self.exception_blocks.get(&idx).unwrap_or(&not_caught);
                        BlockCall::new(*block, [], pool)
                    })
                    .collect::<Vec<_>>();
                let default = BlockCall::new(not_caught, [], pool);
                let jt = self
                    .builder
                    .create_jump_table(JumpTableData::new(default, &targets));
                self.builder.ins().br_table(resume_idx, jt);
                not_caught
            };
            if not_caught != default_target {
                self.builder.switch_to_block(not_caught);
            }
            self.load_frame();
            let rethrow = self.exception_target();
            self.builder.ins().jump(rethrow, &[]);
        }
        if let Some(block) = self.rethrow_block {
            self.builder.switch_to_block(block);
            self.return_to_caller(RESUME_IDX_EXCEPTION);
        }

        // Dispatch on the resume index.
        self.builder.switch_to_block(self.entry);
        let resume_idx = self.builder.block_params(self.entry)[1];
        let pool = &mut self.builder.func.dfg.value_lists;
        let targets = self
            .resume_blocks
            .iter()
            .map(|block| BlockCall::new(*block, [], pool))
            .collect::<Vec<_>>();
        let default_target = BlockCall::new(default_target, [], pool);
        let jt = self
            .builder
            .create_jump_table(JumpTableData::new(default_target, &targets));
        self.builder.ins().br_table(resume_idx, jt);

        self.builder.seal_all_blocks();

        let frame_size = 8
            * (FRAME_HEADER_SLOTS
                + u64::try_from(self.locals.len() + self.max_saved_stack)
                    .unwrap_or_else(|_| unreachable!()));
        for inst in mem::take(&mut self.frame_size_insts) {
            self.builder.func.dfg.insts[inst] = ir::InstructionData::UnaryImm {
                opcode: ir::Opcode::Iconst,
                imm: Imm64::new(frame_size.cast_signed()),
            };
        }
    }

    /// Loads the offset and address of the frame of the function, and assigns them to
    /// `fp_var` and `frame_var`.
    fn load_frame(&mut self) {
        let fp = self.vmctx_load(offset_of!(VmCtx, fp));
        let base = self.vmctx_load(offset_of!(VmCtx, stack_base));
        let frame = self.builder.ins().iadd(base, fp);
        self.builder.def_var(self.fp_var, fp);
        self.builder.def_var(self.frame_var, frame);
    }

    /// Assigns a value to the local with the given index.
    fn set_local(&mut self, index: usize, value: ir::Value) {
        match self.locals[index].0 {
            Some(var) => self.builder.def_var(var, value),
            None => {
                let frame = self.builder.use_var(self.frame_var);
                let header_size =
                    usize::try_from(FRAME_HEADER_SLOTS).unwrap_or_else(|_| unreachable!());
                self.builder.ins().store(
                    MemFlagsData::trusted(),
                    value,
                    frame,
                    ((header_size + index) * 8) as i32,
                );
            }
        }
    }

    /// Saves the live locals and the operand stack in the frame of the function, and allocates a
    /// new resume index whose block is returned. The execution must then leave the function,
    /// and [`Translator::restore_state`] must be called with the returned block.
    fn save_state(&mut self) -> (ir::Block, u32) {
        let frame = self.builder.use_var(self.frame_var);
        let header_size = usize::try_from(FRAME_HEADER_SLOTS).unwrap_or_else(|_| unreachable!());
        for i in 0..self.locals.len() {
            if self
                .live_locals
                .as_ref()
                .is_some_and(|live| !live.contains(i))
            {
                continue;
            }
            // The locals without a variable are already in the frame.
            let Some(var) = self.locals[i].0 else {
                continue;
            };
            let value = self.builder.use_var(var);
            self.builder.ins().store(
                MemFlagsData::trusted(),
                value,
                frame,
                ((header_size + i) * 8) as i32,
            );
        }
        for (i, value) in self.stack.iter().enumerate() {
            self.builder.ins().store(
                MemFlagsData::trusted(),
                *value,
                frame,
                ((header_size + self.locals.len() + i) * 8) as i32,
            );
        }
        self.max_saved_stack = self.max_saved_stack.max(self.stack.len());

        let block = self.builder.create_block();
        let resume_idx = u32::try_from(self.resume_blocks.len()).unwrap_or_else(|_| unreachable!());
        self.resume_blocks.push(block);
        (block, resume_idx)
    }

    /// Switches to the given block, returned by [`Translator::save_state`], and reloads the
    /// frame, the live locals and the operand stack.
    fn restore_state(&mut self, block: ir::Block) {
        self.builder.switch_to_block(block);
        self.load_frame();
        let frame = self.builder.use_var(self.frame_var);
        let header_size = usize::try_from(FRAME_HEADER_SLOTS).unwrap_or_else(|_| unreachable!());
        for i in 0..self.locals.len() {
            if self
                .live_locals
                .as_ref()
                .is_some_and(|live| !live.contains(i))
            {
                continue;
            }
            let (Some(var), ty) = self.locals[i] else {
                continue;
            };
            let value = self.builder.ins().load(
                ty,
                MemFlagsData::trusted(),
                frame,
                ((header_size + i) * 8) as i32,
            );
            self.builder.def_var(var, value);
        }
        for i in 0..self.stack.len() {
            let ty = self.builder.func.dfg.value_type(self.stack[i]);
            self.stack[i] = self.builder.ins().load(
                ty,
                MemFlagsData::trusted(),
                frame,
                ((header_size + self.locals.len() + i) * 8) as i32,
            );
            if let Some(var) = self.stack_vars.get(i) {
                self.builder.def_var(*var, self.stack[i]);
            }
        }
    }

    /// Assigns a variable to each entry of the operand stack below `height` that doesn't have
    /// one yet. Must be called when a control construct starts, `height` being its height,
    /// which is always superior or equal to the height of the parent construct.
    /// See [`Translator::stack_vars`].
    fn assign_stack_vars(&mut self, height: usize) {
        for i in self.stack_vars.len()..height {
            let ty = self.builder.func.dfg.value_type(self.stack[i]);
            let var = self.builder.declare_var(ty);
            self.builder.def_var(var, self.stack[i]);
            self.stack_vars.push(var);
        }
    }

    /// Writes `status` to the `VmCtx`, alongside with the function being compiled and
    /// `resume_idx` as the location where to continue the execution, then returns to the host.
    fn yield_to_host(&mut self, status: u32, resume_idx: u32) {
        let self_addr = self.self_addr();
        self.builder.ins().store(
            MemFlagsData::trusted(),
            self_addr,
            self.vmctx,
            offset_of!(VmCtx, resume_fn) as i32,
        );
        let resume_idx = self.builder.ins().iconst(types::I32, i64::from(resume_idx));
        self.builder.ins().store(
            MemFlagsData::trusted(),
            resume_idx,
            self.vmctx,
            offset_of!(VmCtx, resume_idx) as i32,
        );
        let status = self.builder.ins().iconst(types::I32, i64::from(status));
        self.builder.ins().store(
            MemFlagsData::trusted(),
            status,
            self.vmctx,
            offset_of!(VmCtx, status) as i32,
        );
        self.builder.ins().return_(&[]);
    }

    /// Writes the Wasm parameters of a call to a Wasm function to the values buffer, saves the
    /// state of the function, and writes the header of the frame of the callee. Must be
    /// followed with a tail call to the callee with a resume index of 0, then with
    /// [`Translator::finish_wasm_call`] with the returned block.
    fn prepare_wasm_call(&mut self, num_params: usize) -> ir::Block {
        // TODO: the parameters (and similarly the results in `emit_return`) are passed through
        // memory; consider adding a few `i64` parameters to `wasm_func_signature` in order to
        // pass the first parameters and results in registers
        let params = self
            .stack
            .drain(self.stack.len() - num_params..)
            .collect::<Vec<_>>();
        if !params.is_empty() {
            let values = self.vmctx_load(offset_of!(VmCtx, values));
            for (i, param) in params.into_iter().enumerate() {
                // `values_len` is at least the number of parameters and results of every
                // function type.
                self.builder
                    .ins()
                    .store(MemFlagsData::trusted(), param, values, (i * 8) as i32);
            }
        }

        let (block, resume_idx) = self.save_state();

        // The function checks when it starts that the header of the frame of a callee fits in
        // the Wasm stack.
        let fp = self.builder.use_var(self.fp_var);
        let frame = self.builder.use_var(self.frame_var);
        let frame_size = self.builder.ins().iconst(types::I64, 0);
        self.frame_size_insts
            .push(self.builder.func.dfg.value_def(frame_size).unwrap_inst());
        let callee_fp = self.builder.ins().iadd(fp, frame_size);
        let callee_frame = self.builder.ins().iadd(frame, frame_size);
        let self_addr = self.self_addr();
        let resume_idx = self.builder.ins().iconst(types::I64, i64::from(resume_idx));
        for (i, value) in [self_addr, resume_idx, fp].into_iter().enumerate() {
            self.builder
                .ins()
                .store(MemFlagsData::trusted(), value, callee_frame, (i * 8) as i32);
        }
        self.builder.ins().store(
            MemFlagsData::trusted(),
            callee_fp,
            self.vmctx,
            offset_of!(VmCtx, fp) as i32,
        );
        block
    }

    /// Continues the translation after the tail call to a Wasm function, and pushes its results on the
    /// operand stack. `block` must be the block returned by [`Translator::prepare_wasm_call`].
    fn finish_wasm_call(&mut self, block: ir::Block, results: &[ir::Type]) {
        // What to do if the callee throws an exception that this function might catch.
        if let Some((height, live_locals)) = self.frames.iter().rev().find_map(|frame| match &frame
            .kind
        {
            FrameKind::TryTable { live_locals, .. } => Some((frame.height, live_locals.clone())),
            _ => None,
        }) {
            let exception_block = self.builder.create_block();
            self.builder.set_cold_block(exception_block);
            let resume_idx =
                u32::try_from(self.resume_blocks.len() - 1).unwrap_or_else(|_| unreachable!());
            self.exception_blocks.insert(resume_idx, exception_block);

            // Only what the code that catches the exception needs is restored.
            let live_locals = mem::replace(&mut self.live_locals, live_locals);
            let caught_stack = self.stack[..height].to_vec();
            let stack = mem::replace(&mut self.stack, caught_stack);
            self.restore_state(exception_block);
            self.stack = stack;
            self.live_locals = live_locals;
            let target = self.exception_target();
            self.builder.ins().jump(target, &[]);
        }

        self.restore_state(block);
        self.push_values(results);
    }

    /// Returns the block to jump to in order to throw the exception found in the [`VmCtx`] from the
    /// current location. See [`FrameKind::TryTable`] for the requirements.
    fn exception_target(&mut self) -> ir::Block {
        for frame in self.frames.iter_mut().rev() {
            if let FrameKind::TryTable {
                handler,
                handler_reached,
                ..
            } = &mut frame.kind
            {
                *handler_reached = true;
                return *handler;
            }
        }
        if let Some(block) = self.rethrow_block {
            return block;
        }
        let block = self.builder.create_block();
        self.builder.set_cold_block(block);
        self.rethrow_block = Some(block);
        block
    }

    /// Writes the results to the values buffer, then returns to the caller.
    fn emit_return(&mut self, results: &[ir::Value]) {
        if !results.is_empty() {
            let values = self.vmctx_load(offset_of!(VmCtx, values));
            for (i, result) in results.iter().enumerate() {
                // `values_len` is at least the number of parameters and results of every
                // function.
                self.builder
                    .ins()
                    .store(MemFlagsData::trusted(), *result, values, (i * 8) as i32);
            }
        }
        self.return_to_caller(0);
    }

    /// Tail-calls the location found in the header of the frame of the function. `resume_idx_flags` is
    /// added to the resume index, and must be 0 or [`RESUME_IDX_EXCEPTION`].
    fn return_to_caller(&mut self, resume_idx_flags: u32) {
        let frame = self.builder.use_var(self.frame_var);
        let [return_fn, return_idx, return_fp] = [0, 8, 16].map(|offset| {
            self.builder
                .ins()
                .load(types::I64, MemFlagsData::trusted(), frame, offset)
        });
        self.builder.ins().store(
            MemFlagsData::trusted(),
            return_fp,
            self.vmctx,
            offset_of!(VmCtx, fp) as i32,
        );
        let mut return_idx = self.builder.ins().ireduce(types::I32, return_idx);
        if resume_idx_flags != 0 {
            return_idx = self
                .builder
                .ins()
                .bor_imm_u(return_idx, i64::from(resume_idx_flags));
        }
        self.builder.ins().return_call_indirect(
            self.wasm_sig,
            return_fn,
            &[self.vmctx, return_idx],
        );
    }

    /// Loads the address of the function being compiled from the `VmCtx`.
    fn self_addr(&mut self) -> ir::Value {
        // Done through the `VmCtx` rather than with `func_addr` in order to not have to
        // support the relocations that `func_addr` produces on each architecture.
        let func_addrs = self.vmctx_load(offset_of!(VmCtx, func_addrs));
        self.builder.ins().load(
            types::I64,
            MemFlagsData::trusted(),
            func_addrs,
            (self.func_idx * 8) as i32,
        )
    }

    /// Returns the block that writes the given `STATUS_TRAP_*` constant and returns to the
    /// host.
    fn trap_block(&mut self, status: u32) -> ir::Block {
        if let Some((_, block)) = self.trap_blocks.iter().find(|(s, _)| *s == status) {
            return *block;
        }
        let block = self.builder.create_block();
        self.builder.set_cold_block(block);
        self.trap_blocks.push((status, block));
        block
    }

    /// Traps with the given `STATUS_TRAP_*` constant if `condition` is non-zero.
    fn trap_if(&mut self, condition: ir::Value, status: u32) {
        let trap = self.trap_block(status);
        let next = self.builder.create_block();
        self.builder.ins().brif(condition, trap, &[], next, &[]);
        self.builder.switch_to_block(next);
    }

    /// Loads the results of a call to a Wasm function, or the values of an exception, from the values
    /// buffer, and pushes them on the operand stack.
    fn push_values(&mut self, results: &[ir::Type]) {
        if results.is_empty() {
            return;
        }
        let values = self.vmctx_load(offset_of!(VmCtx, values));
        for (i, ty) in results.iter().enumerate() {
            // `values_len` is at least the number of parameters and results of every function
            // type.
            let result =
                self.builder
                    .ins()
                    .load(*ty, MemFlagsData::trusted(), values, (i * 8) as i32);
            self.stack.push(result);
        }
    }

    fn create_block_with_params(&mut self, tys: &[ir::Type]) -> ir::Block {
        let block = self.builder.create_block();
        for ty in tys {
            self.builder.append_block_param(block, *ty);
        }
        block
    }

    fn block_type(&self, ty: BlockType) -> Result<(Vec<ir::Type>, Vec<ir::Type>), Error> {
        Ok(match ty {
            BlockType::Empty => (Vec::new(), Vec::new()),
            BlockType::Type(t) => (Vec::new(), vec![val_type(t)?]),
            BlockType::FuncType(idx) => {
                let sig = &self.types[idx as usize];
                (sig.params.clone(), sig.results.clone())
            }
        })
    }

    fn top_n(&self, n: usize) -> Vec<BlockArg> {
        self.stack[self.stack.len() - n..]
            .iter()
            .map(|v| BlockArg::Value(*v))
            .collect()
    }

    /// Returns the block to jump to and the number of arguments when branching to the given
    /// relative depth.
    fn branch_target(&mut self, depth: u32) -> (ir::Block, usize) {
        let idx = self.frames.len() - 1 - depth as usize;
        let frame = &mut self.frames[idx];
        match frame.kind {
            FrameKind::Loop { header } => (header, frame.num_params),
            _ => {
                frame.dest_reached = true;
                (frame.dest, frame.num_results)
            }
        }
    }

    fn vmctx_load(&mut self, offset: usize) -> ir::Value {
        self.builder.ins().load(
            types::I64,
            MemFlagsData::trusted(),
            self.vmctx,
            offset as i32,
        )
    }

    /// Loads the size in bytes of the linear memory.
    fn mem_len(&mut self) -> ir::Value {
        if !self.memory_shared {
            return self.vmctx_load(offset_of!(VmCtx, mem_len));
        }
        // Another thread might grow the memory at any time. This doesn't have to be an atomic load
        // with an ordering, as the size never decreases, and as a thread that has been told by
        // another thread that the memory has grown has necessarily executed an atomic instruction,
        // which prevents loads from being reordered.
        let ptr = self.vmctx_load(offset_of!(VmCtx, shared_mem_len));
        self.builder
            .ins()
            .load(types::I64, MemFlagsData::trusted(), ptr, 0)
    }

    /// Same as [`Translator::mem_addr`], but also traps if the address isn't a multiple of
    /// `access_size`, which must be a power of two inferior or equal to [`MEMORY_ALIGN`].
    fn atomic_addr(&mut self, memarg: &wasmparser::MemArg, access_size: u64) -> ir::Value {
        let ptr = self.mem_addr(memarg, access_size);
        // The start of the memory is aligned on `MEMORY_ALIGN`.
        let misaligned = self.builder.ins().band_imm_u(ptr, (access_size - 1) as i64);
        self.trap_if(misaligned, STATUS_TRAP_UNALIGNED_ATOMIC);
        ptr
    }

    /// Translates an atomic read-modify-write instruction that accesses a value of type `access_ty`
    /// and whose operand and result are of type `ty`.
    fn atomic_rmw(
        &mut self,
        memarg: &wasmparser::MemArg,
        op: AtomicRmwOp,
        access_ty: ir::Type,
        ty: ir::Type,
    ) {
        let mut operand = self.stack.pop().unwrap_or_else(|| unreachable!());
        let ptr = self.atomic_addr(memarg, u64::from(access_ty.bytes()));
        if access_ty != ty {
            operand = self.builder.ins().ireduce(access_ty, operand);
        }
        let mut result =
            self.builder
                .ins()
                .atomic_rmw(access_ty, MemFlagsData::new(), op, ptr, operand);
        if access_ty != ty {
            result = self.builder.ins().uextend(ty, result);
        }
        self.stack.push(result);
    }

    /// Same as [`Translator::atomic_rmw`], for the compare-exchange instructions.
    fn atomic_cmpxchg(&mut self, memarg: &wasmparser::MemArg, access_ty: ir::Type, ty: ir::Type) {
        let mut replacement = self.stack.pop().unwrap_or_else(|| unreachable!());
        let expected = self.stack.pop().unwrap_or_else(|| unreachable!());
        let ptr = self.atomic_addr(memarg, u64::from(access_ty.bytes()));
        if access_ty == ty {
            let result =
                self.builder
                    .ins()
                    .atomic_cas(MemFlagsData::new(), ptr, expected, replacement);
            self.stack.push(result);
            return;
        }

        // The value found in memory is compared with all the bits of the expected value. If the
        // expected value doesn't fit in `access_ty`, they are never equal, in which case the value
        // found in memory is written back.
        let narrow_expected = self.builder.ins().ireduce(access_ty, expected);
        replacement = self.builder.ins().ireduce(access_ty, replacement);
        let extended = self.builder.ins().uextend(ty, narrow_expected);
        let fits = self.builder.ins().icmp(IntCC::Equal, extended, expected);
        // If the comparison can't succeed, this writes the value that is already there.
        let replacement = self
            .builder
            .ins()
            .select(fits, replacement, narrow_expected);
        let result =
            self.builder
                .ins()
                .atomic_cas(MemFlagsData::new(), ptr, narrow_expected, replacement);
        let result = self.builder.ins().uextend(ty, result);
        self.stack.push(result);
    }

    /// Pops the address accessed by `memory.atomic.wait32`, `memory.atomic.wait64`, or
    /// `memory.atomic.notify`, checks it the same way as [`Translator::atomic_addr`], and returns
    /// it as an `i32` Wasm address that includes the offset.
    fn checked_atomic_wasm_addr(
        &mut self,
        memarg: &wasmparser::MemArg,
        access_size: u64,
    ) -> ir::Value {
        let ptr = self.atomic_addr(memarg, access_size);
        let base = self.vmctx_load(offset_of!(VmCtx, mem_base));
        // Fits in 32 bits, as it is within the bounds of the memory.
        let address = self.builder.ins().isub(ptr, base);
        self.builder.ins().ireduce(types::I32, address)
    }

    /// Goes back to the host in order for it to execute the instruction designated by `import_idx`,
    /// which is one of the `IMPORT_IDX_*` constants, then pushes the result, which is always an
    /// `i32`, on the operand stack. There must be at most three parameters.
    fn host_instruction(&mut self, import_idx: u32, params: &[ir::Value]) {
        // The values buffer always has at least three slots.
        let values = self.vmctx_load(offset_of!(VmCtx, values));
        for (i, param) in params.iter().enumerate() {
            self.builder
                .ins()
                .store(MemFlagsData::trusted(), *param, values, (i * 8) as i32);
        }
        let import_idx = self.builder.ins().iconst(types::I32, i64::from(import_idx));
        self.builder.ins().store(
            MemFlagsData::trusted(),
            import_idx,
            self.vmctx,
            offset_of!(VmCtx, import_idx) as i32,
        );
        let (block, resume_idx) = self.save_state();
        self.yield_to_host(STATUS_YIELDED, resume_idx);
        self.restore_state(block);

        let values = self.vmctx_load(offset_of!(VmCtx, values));
        let result = self
            .builder
            .ins()
            .load(types::I32, MemFlagsData::trusted(), values, 0);
        self.stack.push(result);
    }

    /// Pops a Wasm address, bounds-checks it, and returns the native address to access.
    fn mem_addr(&mut self, memarg: &wasmparser::MemArg, access_size: u64) -> ir::Value {
        let addr = self.stack.pop().unwrap_or_else(|| unreachable!());
        let addr = self.builder.ins().uextend(types::I64, addr);
        let mem_len = self.mem_len();
        // Can't overflow, as `addr` and `memarg.offset` both fit in 32 bits.
        let end = self
            .builder
            .ins()
            .iadd_imm_u(addr, (memarg.offset + access_size) as i64);
        let oob = self
            .builder
            .ins()
            .icmp(IntCC::UnsignedGreaterThan, end, mem_len);
        self.trap_if(oob, STATUS_TRAP_OUT_OF_BOUNDS);
        let base = self.vmctx_load(offset_of!(VmCtx, mem_base));
        let ptr = self.builder.ins().iadd(base, addr);
        self.builder.ins().iadd_imm_u(ptr, memarg.offset as i64)
    }

    /// Bounds-checks the range of `len` bytes, where `len` is an `i64`, starting at the given
    /// Wasm address, and returns the native address of the start of the range.
    fn mem_range(&mut self, addr: ir::Value, len: ir::Value) -> ir::Value {
        let addr = self.builder.ins().uextend(types::I64, addr);
        let mem_len = self.mem_len();
        // Can't overflow, as `addr` and `len` both fit in 32 bits.
        let end = self.builder.ins().iadd(addr, len);
        let oob = self
            .builder
            .ins()
            .icmp(IntCC::UnsignedGreaterThan, end, mem_len);
        self.trap_if(oob, STATUS_TRAP_OUT_OF_BOUNDS);
        let base = self.vmctx_load(offset_of!(VmCtx, mem_base));
        self.builder.ins().iadd(base, addr)
    }

    /// Returns the address of the [`DataSegmentInfo`] of the given data segment.
    fn data_segment(&mut self, data_index: u32) -> ir::Value {
        let segments = self.vmctx_load(offset_of!(VmCtx, data_segments));
        // Can't overflow, as the module contains all the segments.
        let offset = i64::from(data_index)
            * i64::try_from(size_of::<DataSegmentInfo>()).unwrap_or_else(|_| unreachable!());
        self.builder.ins().iadd_imm_u(segments, offset)
    }

    fn load(
        &mut self,
        memarg: &wasmparser::MemArg,
        size: u64,
        f: impl FnOnce(&mut FunctionBuilder, MemFlagsData, ir::Value) -> ir::Value,
    ) {
        let ptr = self.mem_addr(memarg, size);
        let v = f(&mut self.builder, MemFlagsData::new(), ptr);
        self.stack.push(v);
    }

    fn store(
        &mut self,
        memarg: &wasmparser::MemArg,
        size: u64,
        f: impl FnOnce(&mut FunctionBuilder, MemFlagsData, ir::Value, ir::Value),
    ) {
        let val = self.stack.pop().unwrap_or_else(|| unreachable!());
        let ptr = self.mem_addr(memarg, size);
        f(&mut self.builder, MemFlagsData::new(), val, ptr);
    }

    fn translate_op(&mut self, op: Operator) -> Result<(), Error> {
        // In unreachable code, only keep track of the nesting of control constructs.
        if !self.reachable {
            match op {
                Operator::Block { .. }
                | Operator::Loop { .. }
                | Operator::If { .. }
                | Operator::TryTable { .. } => {
                    self.frames.push(Frame {
                        kind: FrameKind::Dead,
                        dest: self.frames.last().unwrap().dest,
                        dest_reached: false,
                        num_params: 0,
                        num_results: 0,
                        height: self.stack.len(),
                    });
                    return Ok(());
                }
                Operator::Else | Operator::End => {}
                _ => return Ok(()),
            }
        }

        let i32t = types::I32;
        let i64t = types::I64;

        match op {
            Operator::Nop => {}
            Operator::Unreachable => {
                let trap = self.trap_block(STATUS_TRAP_UNREACHABLE);
                self.builder.ins().jump(trap, &[]);
                self.reachable = false;
            }

            Operator::Block { blockty } => {
                let (params, results) = self.block_type(blockty)?;
                let dest = self.create_block_with_params(&results);
                self.assign_stack_vars(self.stack.len() - params.len());
                self.frames.push(Frame {
                    kind: FrameKind::Block,
                    dest,
                    dest_reached: false,
                    num_params: params.len(),
                    num_results: results.len(),
                    height: self.stack.len() - params.len(),
                });
            }
            Operator::TryTable { try_table } => {
                let (params, results) = self.block_type(try_table.ty)?;
                let dest = self.create_block_with_params(&results);
                let handler = self.builder.create_block();
                self.builder.set_cold_block(handler);
                self.assign_stack_vars(self.stack.len() - params.len());
                self.frames.push(Frame {
                    kind: FrameKind::TryTable {
                        catches: try_table.catches,
                        handler,
                        handler_reached: false,
                        live_locals: self.live_locals.take(),
                    },
                    dest,
                    dest_reached: false,
                    num_params: params.len(),
                    num_results: results.len(),
                    height: self.stack.len() - params.len(),
                });
            }
            Operator::Throw { tag_index } => {
                let types = self.types;
                let num_values = types[self.tags[tag_index as usize] as usize].params.len();
                let values = self.stack.split_off(self.stack.len() - num_values);
                if !values.is_empty() {
                    let buffer = self.vmctx_load(offset_of!(VmCtx, values));
                    for (i, value) in values.into_iter().enumerate() {
                        // `values_len` is at least the number of parameters of every type.
                        self.builder.ins().store(
                            MemFlagsData::trusted(),
                            value,
                            buffer,
                            (i * 8) as i32,
                        );
                    }
                }
                let tag = self.builder.ins().iconst(i32t, i64::from(tag_index));
                self.builder.ins().store(
                    MemFlagsData::trusted(),
                    tag,
                    self.vmctx,
                    offset_of!(VmCtx, exception_tag) as i32,
                );
                let len = self.builder.ins().iconst(i32t, num_values as i64);
                self.builder.ins().store(
                    MemFlagsData::trusted(),
                    len,
                    self.vmctx,
                    offset_of!(VmCtx, exception_len) as i32,
                );
                let target = self.exception_target();
                self.builder.ins().jump(target, &[]);
                self.reachable = false;
            }
            Operator::ThrowRef => {
                let reference = self.stack.pop().unwrap_or_else(|| unreachable!());
                let is_null = self.builder.ins().icmp_imm_u(IntCC::Equal, reference, 0);
                self.trap_if(is_null, STATUS_TRAP_NULL_EXCEPTION);
                self.builder.ins().store(
                    MemFlagsData::trusted(),
                    reference,
                    self.vmctx,
                    offset_of!(VmCtx, exception_ref) as i32,
                );
                let import_idx = self
                    .builder
                    .ins()
                    .iconst(i32t, i64::from(IMPORT_IDX_LOAD_EXCEPTION));
                self.builder.ins().store(
                    MemFlagsData::trusted(),
                    import_idx,
                    self.vmctx,
                    offset_of!(VmCtx, import_idx) as i32,
                );
                // The rest of the operand stack is no longer needed.
                self.stack.truncate(self.stack_vars.len());
                let (block, resume_idx) = self.save_state();
                self.yield_to_host(STATUS_YIELDED, resume_idx);
                self.restore_state(block);
                let target = self.exception_target();
                self.builder.ins().jump(target, &[]);
                self.reachable = false;
            }
            Operator::RefNull { hty } if is_exception_ref(hty) => {
                let v = self.builder.ins().iconst(i64t, 0);
                self.stack.push(v);
            }
            Operator::RefIsNull => {
                // The only references that can be on the operand stack are the ones to exceptions.
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let c = self.builder.ins().icmp_imm_u(IntCC::Equal, a, 0);
                let v = self.builder.ins().uextend(i32t, c);
                self.stack.push(v);
            }
            Operator::Loop { blockty } => {
                let (params, results) = self.block_type(blockty)?;
                let header = self.create_block_with_params(&params);
                let dest = self.create_block_with_params(&results);
                let args = self.top_n(params.len());
                let height = self.stack.len() - params.len();
                self.assign_stack_vars(height);
                self.builder.ins().jump(header, &args);
                self.stack.truncate(height);
                self.builder.switch_to_block(header);
                // `use_var` might add parameters to the block, which must be retrieved before.
                let header_params = self.builder.block_params(header).to_vec();
                for (i, var) in self.stack_vars.iter().enumerate() {
                    self.stack[i] = self.builder.use_var(*var);
                }
                self.stack.extend_from_slice(&header_params);
                self.frames.push(Frame {
                    kind: FrameKind::Loop { header },
                    dest,
                    dest_reached: false,
                    num_params: params.len(),
                    num_results: results.len(),
                    height,
                });
            }
            Operator::If { blockty } => {
                let cond = self.stack.pop().unwrap_or_else(|| unreachable!());
                let (params, results) = self.block_type(blockty)?;
                let then_block = self.builder.create_block();
                let else_block = self.builder.create_block();
                let dest = self.create_block_with_params(&results);
                let height = self.stack.len() - params.len();
                self.assign_stack_vars(height);
                self.builder
                    .ins()
                    .brif(cond, then_block, &[], else_block, &[]);
                self.builder.switch_to_block(then_block);
                self.frames.push(Frame {
                    kind: FrameKind::If {
                        else_block,
                        else_seen: false,
                        params: self.stack[height..].to_vec(),
                    },
                    dest,
                    dest_reached: false,
                    num_params: params.len(),
                    num_results: results.len(),
                    height,
                });
            }
            Operator::Else => {
                let reachable = self.reachable;
                let args = if reachable {
                    self.top_n(self.frames.last().unwrap().num_results)
                } else {
                    Vec::new()
                };
                let frame = self.frames.last_mut().unwrap();
                let FrameKind::If {
                    else_block,
                    else_seen,
                    params,
                } = &mut frame.kind
                else {
                    // `else` of an `if` located in unreachable code.
                    return Ok(());
                };
                if reachable {
                    self.builder.ins().jump(frame.dest, &args);
                    frame.dest_reached = true;
                }
                *else_seen = true;
                let else_block = *else_block;
                let params = params.clone();
                self.stack.truncate(frame.height);
                self.stack_vars.truncate(frame.height);
                self.builder.switch_to_block(else_block);
                for (i, var) in self.stack_vars.iter().enumerate() {
                    self.stack[i] = self.builder.use_var(*var);
                }
                self.stack.extend_from_slice(&params);
                self.reachable = true;
            }
            Operator::End => {
                let mut frame = self.frames.pop().unwrap();
                if let FrameKind::Dead = frame.kind {
                    return Ok(());
                }
                if self.reachable {
                    let args = self.top_n(frame.num_results);
                    self.builder.ins().jump(frame.dest, &args);
                    frame.dest_reached = true;
                }
                if let FrameKind::If {
                    else_block,
                    else_seen: false,
                    params,
                } = &frame.kind
                {
                    // Implicit empty `else` branch: forward the parameters as results.
                    self.builder.switch_to_block(*else_block);
                    let args: Vec<BlockArg> = params.iter().map(|v| BlockArg::Value(*v)).collect();
                    self.builder.ins().jump(frame.dest, &args);
                    frame.dest_reached = true;
                }
                self.stack.truncate(frame.height);
                self.stack_vars.truncate(frame.height);
                if let FrameKind::TryTable {
                    catches,
                    handler,
                    handler_reached: true,
                    live_locals,
                } = &frame.kind
                {
                    self.builder.switch_to_block(*handler);
                    // `false` if the previous clauses catch all the exceptions.
                    let mut is_reachable = true;
                    for catch in catches {
                        if !is_reachable {
                            break;
                        }
                        let (tag, label, has_ref) = match *catch {
                            wasmparser::Catch::One { tag, label } => (Some(tag), label, false),
                            wasmparser::Catch::OneRef { tag, label } => (Some(tag), label, true),
                            wasmparser::Catch::All { label } => (None, label, false),
                            wasmparser::Catch::AllRef { label } => (None, label, true),
                        };
                        let mut next = None;
                        if let Some(tag) = tag {
                            let next = *next.insert(self.builder.create_block());
                            self.builder.set_cold_block(next);
                            let matches = self.builder.create_block();
                            self.builder.set_cold_block(matches);
                            let thrown_tag = self.builder.ins().load(
                                i32t,
                                MemFlagsData::trusted(),
                                self.vmctx,
                                offset_of!(VmCtx, exception_tag) as i32,
                            );
                            let is_equal = self.builder.ins().icmp_imm_u(
                                IntCC::Equal,
                                thrown_tag,
                                i64::from(tag),
                            );
                            self.builder.ins().brif(is_equal, matches, &[], next, &[]);
                            self.builder.switch_to_block(matches);
                        }

                        for (i, var) in self.stack_vars.iter().enumerate() {
                            self.stack[i] = self.builder.use_var(*var);
                        }
                        if has_ref {
                            let fp = self.builder.use_var(self.fp_var);
                            let frame_size = self.builder.ins().iconst(i64t, 0);
                            self.frame_size_insts
                                .push(self.builder.func.dfg.value_def(frame_size).unwrap_inst());
                            let stack_top = self.builder.ins().iadd(fp, frame_size);
                            self.builder.ins().store(
                                MemFlagsData::trusted(),
                                stack_top,
                                self.vmctx,
                                offset_of!(VmCtx, stack_top) as i32,
                            );
                            let import_idx = self
                                .builder
                                .ins()
                                .iconst(i32t, i64::from(IMPORT_IDX_STORE_EXCEPTION));
                            self.builder.ins().store(
                                MemFlagsData::trusted(),
                                import_idx,
                                self.vmctx,
                                offset_of!(VmCtx, import_idx) as i32,
                            );
                            self.live_locals = live_locals.clone();
                            let (block, resume_idx) = self.save_state();
                            self.yield_to_host(STATUS_YIELDED, resume_idx);
                            self.restore_state(block);
                        }
                        if let Some(tag) = tag {
                            let types = self.types;
                            self.push_values(&types[self.tags[tag as usize] as usize].params);
                        }
                        if has_ref {
                            let reference = self.vmctx_load(offset_of!(VmCtx, exception_ref));
                            self.stack.push(reference);
                        }
                        // The labels are relative to the parent of the `try_table`.
                        let (target, n) = self.branch_target(label);
                        let args = self.top_n(n);
                        self.builder.ins().jump(target, &args);
                        self.stack.truncate(frame.height);
                        match next {
                            Some(next) => self.builder.switch_to_block(next),
                            None => is_reachable = false,
                        }
                    }
                    if is_reachable {
                        let target = self.exception_target();
                        self.builder.ins().jump(target, &[]);
                    }
                }
                self.builder.switch_to_block(frame.dest);
                // `use_var` might add parameters to the block, which must be retrieved before.
                let dest_params = self.builder.block_params(frame.dest).to_vec();
                // Blocks that can't be reached must stay empty, as nothing terminates them.
                if frame.dest_reached {
                    for (i, var) in self.stack_vars.iter().enumerate() {
                        self.stack[i] = self.builder.use_var(*var);
                    }
                }
                // The entries between the height of the parent frame and the height of the
                // construct can now be popped, and thus no longer have a variable.
                self.stack_vars
                    .truncate(self.frames.last().map_or(0, |parent| parent.height));
                self.stack.extend_from_slice(&dest_params);
                self.reachable = frame.dest_reached;
            }
            Operator::Br { relative_depth } => {
                let (target, n) = self.branch_target(relative_depth);
                let args = self.top_n(n);
                self.builder.ins().jump(target, &args);
                self.reachable = false;
            }
            Operator::BrIf { relative_depth } => {
                let cond = self.stack.pop().unwrap_or_else(|| unreachable!());
                let (target, n) = self.branch_target(relative_depth);
                let args = self.top_n(n);
                let next = self.builder.create_block();
                self.builder.ins().brif(cond, target, &args, next, &[]);
                self.builder.switch_to_block(next);
            }
            Operator::BrTable { targets } => {
                let index = self.stack.pop().unwrap_or_else(|| unreachable!());
                let mut depths = Vec::new();
                for t in targets.targets() {
                    depths.push(t?);
                }
                let (default, n) = self.branch_target(targets.default());
                let args = self.top_n(n);
                let pool = &mut self.builder.func.dfg.value_lists;
                let default_call = BlockCall::new(default, args.iter().copied(), pool);
                let mut table = Vec::with_capacity(depths.len());
                for depth in depths {
                    let (target, _) = self.branch_target(depth);
                    let pool = &mut self.builder.func.dfg.value_lists;
                    table.push(BlockCall::new(target, args.iter().copied(), pool));
                }
                let jt = self
                    .builder
                    .create_jump_table(JumpTableData::new(default_call, &table));
                self.builder.ins().br_table(index, jt);
                self.reachable = false;
            }
            Operator::Return => {
                let n = self.funcs[self.func_idx].results.len();
                let results = self.stack[self.stack.len() - n..].to_vec();
                self.emit_return(&results);
                self.reachable = false;
            }
            Operator::Call { function_index } if (function_index as usize) < self.num_imports => {
                // Calling an import consists in writing its parameters to the values buffer and
                // its index to `import_idx`, then going back to the host. The host writes the
                // result to the values buffer before resuming the execution.
                // `Builder::build` checks that all imports have at most one result.
                let funcs = self.funcs;
                let sig = &funcs[function_index as usize];
                let result_ty = sig.results.first().copied();
                let params = self
                    .stack
                    .drain(self.stack.len() - sig.params.len()..)
                    .collect::<Vec<_>>();
                if !params.is_empty() {
                    let values = self.vmctx_load(offset_of!(VmCtx, values));
                    for (i, param) in params.into_iter().enumerate() {
                        // `values_len` is at least the number of parameters and results of
                        // every function.
                        self.builder.ins().store(
                            MemFlagsData::trusted(),
                            param,
                            values,
                            (i * 8) as i32,
                        );
                    }
                }
                let import_idx = self.builder.ins().iconst(i32t, i64::from(function_index));
                self.builder.ins().store(
                    MemFlagsData::trusted(),
                    import_idx,
                    self.vmctx,
                    offset_of!(VmCtx, import_idx) as i32,
                );
                let (block, resume_idx) = self.save_state();
                self.yield_to_host(STATUS_YIELDED, resume_idx);
                self.restore_state(block);

                if let Some(ty) = result_ty {
                    let values = self.vmctx_load(offset_of!(VmCtx, values));
                    let result = self
                        .builder
                        .ins()
                        .load(ty, MemFlagsData::trusted(), values, 0);
                    self.stack.push(result);
                }
            }
            Operator::Call { function_index } => {
                let funcs = self.funcs;
                let sig = &funcs[function_index as usize];
                let func_ref = match self.func_refs.get(&function_index) {
                    Some(r) => *r,
                    None => {
                        let r = import_wasm_func(&mut self.builder, function_index);
                        self.func_refs.insert(function_index, r);
                        r
                    }
                };
                let block = self.prepare_wasm_call(sig.params.len());
                let zero = self.builder.ins().iconst(i32t, 0);
                self.builder
                    .ins()
                    .return_call(func_ref, &[self.vmctx, zero]);
                self.finish_wasm_call(block, &sig.results);
            }
            Operator::CallIndirect {
                type_index,
                table_index,
            } => {
                let types = self.types;
                let sig = &types[type_index as usize];
                let index = self.stack.pop().unwrap_or_else(|| unreachable!());
                let index = self.builder.ins().uextend(i64t, index);

                // Load the location of the table, and check that the index is in bounds.
                let tables = self.vmctx_load(offset_of!(VmCtx, tables));
                let table_offset = table_index as usize * size_of::<TableInfo>();
                let table_len = self.builder.ins().load(
                    i64t,
                    MemFlagsData::trusted(),
                    tables,
                    (table_offset + offset_of!(TableInfo, len)) as i32,
                );
                let table_base = self.builder.ins().load(
                    i64t,
                    MemFlagsData::trusted(),
                    tables,
                    (table_offset + offset_of!(TableInfo, base)) as i32,
                );
                let oob =
                    self.builder
                        .ins()
                        .icmp(IntCC::UnsignedGreaterThanOrEqual, index, table_len);
                self.trap_if(oob, STATUS_TRAP_TABLE_OUT_OF_BOUNDS);

                // Load the element, and check that it is non-null and has the right signature.
                let entry_offset = self
                    .builder
                    .ins()
                    .imul_imm_u(index, size_of::<TableEntry>() as i64);
                let entry = self.builder.ins().iadd(table_base, entry_offset);
                let callee = self.builder.ins().load(
                    i64t,
                    MemFlagsData::trusted(),
                    entry,
                    offset_of!(TableEntry, func) as i32,
                );
                let is_null = self.builder.ins().icmp_imm_u(IntCC::Equal, callee, 0);
                self.trap_if(is_null, STATUS_TRAP_INDIRECT_CALL_TO_NULL);
                let type_id = self.builder.ins().load(
                    i64t,
                    MemFlagsData::trusted(),
                    entry,
                    offset_of!(TableEntry, type_id) as i32,
                );
                let bad_sig = self.builder.ins().icmp_imm_u(
                    IntCC::NotEqual,
                    type_id,
                    self.type_ids[type_index as usize].cast_signed(),
                );
                self.trap_if(bad_sig, STATUS_TRAP_BAD_SIGNATURE);

                let block = self.prepare_wasm_call(sig.params.len());
                let zero = self.builder.ins().iconst(i32t, 0);
                self.builder
                    .ins()
                    .return_call_indirect(self.wasm_sig, callee, &[self.vmctx, zero]);
                self.finish_wasm_call(block, &sig.results);
            }

            Operator::Drop => {
                self.stack.pop().unwrap_or_else(|| unreachable!());
            }
            Operator::Select | Operator::TypedSelect { .. } => {
                let cond = self.stack.pop().unwrap_or_else(|| unreachable!());
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().select(cond, a, b);
                self.stack.push(v);
            }

            Operator::LocalGet { local_index } => {
                let v = match self.locals[local_index as usize] {
                    (Some(var), _) => self.builder.use_var(var),
                    (None, ty) => {
                        let frame = self.builder.use_var(self.frame_var);
                        let slot = FRAME_HEADER_SLOTS + u64::from(local_index);
                        self.builder.ins().load(
                            ty,
                            MemFlagsData::trusted(),
                            frame,
                            (slot * 8) as i32,
                        )
                    }
                };
                self.stack.push(v);
            }
            Operator::LocalSet { local_index } => {
                let v = self.stack.pop().unwrap_or_else(|| unreachable!());
                self.set_local(local_index as usize, v);
            }
            Operator::LocalTee { local_index } => {
                let v = *self.stack.last().unwrap();
                self.set_local(local_index as usize, v);
            }
            Operator::GlobalGet { global_index } => {
                let ty = match self.globals[global_index as usize] {
                    Value::I32(_) => i32t,
                    Value::I64(_) => i64t,
                    Value::F32(_) => types::F32,
                    Value::F64(_) => types::F64,
                };
                let globals = self.vmctx_load(offset_of!(VmCtx, globals));
                let v = self.builder.ins().load(
                    ty,
                    MemFlagsData::trusted(),
                    globals,
                    (global_index * 8) as i32,
                );
                self.stack.push(v);
            }
            Operator::GlobalSet { global_index } => {
                let v = self.stack.pop().unwrap_or_else(|| unreachable!());
                let globals = self.vmctx_load(offset_of!(VmCtx, globals));
                self.builder.ins().store(
                    MemFlagsData::trusted(),
                    v,
                    globals,
                    (global_index * 8) as i32,
                );
            }

            Operator::I32Load { memarg } => {
                self.load(&memarg, 4, |b, f, p| b.ins().load(i32t, f, p, 0))
            }
            Operator::I64Load { memarg } => {
                self.load(&memarg, 8, |b, f, p| b.ins().load(i64t, f, p, 0))
            }
            Operator::I32Load8S { memarg } => {
                self.load(&memarg, 1, |b, f, p| b.ins().sload8(i32t, f, p, 0))
            }
            Operator::I32Load8U { memarg } => {
                self.load(&memarg, 1, |b, f, p| b.ins().uload8(i32t, f, p, 0))
            }
            Operator::I32Load16S { memarg } => {
                self.load(&memarg, 2, |b, f, p| b.ins().sload16(i32t, f, p, 0))
            }
            Operator::I32Load16U { memarg } => {
                self.load(&memarg, 2, |b, f, p| b.ins().uload16(i32t, f, p, 0))
            }
            Operator::I64Load8S { memarg } => {
                self.load(&memarg, 1, |b, f, p| b.ins().sload8(i64t, f, p, 0))
            }
            Operator::I64Load8U { memarg } => {
                self.load(&memarg, 1, |b, f, p| b.ins().uload8(i64t, f, p, 0))
            }
            Operator::I64Load16S { memarg } => {
                self.load(&memarg, 2, |b, f, p| b.ins().sload16(i64t, f, p, 0))
            }
            Operator::I64Load16U { memarg } => {
                self.load(&memarg, 2, |b, f, p| b.ins().uload16(i64t, f, p, 0))
            }
            Operator::I64Load32S { memarg } => {
                self.load(&memarg, 4, |b, f, p| b.ins().sload32(f, p, 0))
            }
            Operator::I64Load32U { memarg } => {
                self.load(&memarg, 4, |b, f, p| b.ins().uload32(f, p, 0))
            }
            Operator::I32Store { memarg } => self.store(&memarg, 4, |b, f, v, p| {
                b.ins().store(f, v, p, 0);
            }),
            Operator::I64Store { memarg } => self.store(&memarg, 8, |b, f, v, p| {
                b.ins().store(f, v, p, 0);
            }),
            Operator::I32Store8 { memarg } | Operator::I64Store8 { memarg } => {
                self.store(&memarg, 1, |b, f, v, p| {
                    b.ins().istore8(f, v, p, 0);
                })
            }
            Operator::I32Store16 { memarg } | Operator::I64Store16 { memarg } => {
                self.store(&memarg, 2, |b, f, v, p| {
                    b.ins().istore16(f, v, p, 0);
                })
            }
            Operator::I64Store32 { memarg } => self.store(&memarg, 4, |b, f, v, p| {
                b.ins().istore32(f, v, p, 0);
            }),
            Operator::MemorySize { .. } => {
                let len = self.mem_len();
                let pages = self.builder.ins().ushr_imm_u(len, 16);
                let v = self.builder.ins().ireduce(i32t, pages);
                self.stack.push(v);
            }
            Operator::MemoryGrow { .. } => {
                // Similar to calling an import: writes the zero-extended delta to the first slot
                // of the values buffer and `IMPORT_IDX_MEMORY_GROW` to `import_idx`, then goes
                // back to the host. The host might grow the memory and writes the result to the
                // values buffer before resuming the execution. The memory might move, but
                // `mem_base` and `mem_len` are loaded again from the `VmCtx` at each access.
                let delta = self.stack.pop().unwrap_or_else(|| unreachable!());
                let delta = self.builder.ins().uextend(i64t, delta);
                self.host_instruction(IMPORT_IDX_MEMORY_GROW, &[delta]);
            }
            Operator::MemoryFill { .. } => {
                let len = self.stack.pop().unwrap_or_else(|| unreachable!());
                let val = self.stack.pop().unwrap_or_else(|| unreachable!());
                let dst = self.stack.pop().unwrap_or_else(|| unreachable!());
                let len = self.builder.ins().uextend(i64t, len);
                let dst = self.mem_range(dst, len);
                let end = self.builder.ins().iadd(dst, len);

                // Writes one byte at a time, from `dst` to `end`.
                let header = self.create_block_with_params(&[i64t]);
                let body = self.builder.create_block();
                let done = self.builder.create_block();
                self.builder.ins().jump(header, &[BlockArg::Value(dst)]);
                self.builder.switch_to_block(header);
                let ptr = self.builder.block_params(header)[0];
                let finished = self.builder.ins().icmp(IntCC::Equal, ptr, end);
                self.builder.ins().brif(finished, done, &[], body, &[]);
                self.builder.switch_to_block(body);
                self.builder.ins().istore8(MemFlagsData::new(), val, ptr, 0);
                let next = self.builder.ins().iadd_imm_u(ptr, 1);
                self.builder.ins().jump(header, &[BlockArg::Value(next)]);
                self.builder.switch_to_block(done);
            }
            Operator::MemoryCopy { .. } => {
                let len = self.stack.pop().unwrap_or_else(|| unreachable!());
                let src = self.stack.pop().unwrap_or_else(|| unreachable!());
                let dst = self.stack.pop().unwrap_or_else(|| unreachable!());
                let len = self.builder.ins().uextend(i64t, len);
                // Both ranges are checked before anything is written, as required by the
                // specification.
                let dst = self.mem_range(dst, len);
                let src = self.mem_range(src, len);

                // Copies one byte at a time. The two ranges might overlap, in which case
                // copying forwards is correct only if the destination is before the source,
                // and copying backwards is correct only if it is after.
                let forward_header = self.create_block_with_params(&[i64t]);
                let forward_body = self.builder.create_block();
                let backward_header = self.create_block_with_params(&[i64t]);
                let backward_body = self.builder.create_block();
                let done = self.builder.create_block();
                let zero = self.builder.ins().iconst(i64t, 0);
                let backward = self
                    .builder
                    .ins()
                    .icmp(IntCC::UnsignedGreaterThan, dst, src);
                self.builder.ins().brif(
                    backward,
                    backward_header,
                    &[BlockArg::Value(len)],
                    forward_header,
                    &[BlockArg::Value(zero)],
                );

                // Forwards, the block parameter is the offset of the next byte to copy.
                self.builder.switch_to_block(forward_header);
                let offset = self.builder.block_params(forward_header)[0];
                let finished = self.builder.ins().icmp(IntCC::Equal, offset, len);
                self.builder
                    .ins()
                    .brif(finished, done, &[], forward_body, &[]);
                self.builder.switch_to_block(forward_body);
                let src_ptr = self.builder.ins().iadd(src, offset);
                let byte = self
                    .builder
                    .ins()
                    .uload8(i32t, MemFlagsData::new(), src_ptr, 0);
                let dst_ptr = self.builder.ins().iadd(dst, offset);
                self.builder
                    .ins()
                    .istore8(MemFlagsData::new(), byte, dst_ptr, 0);
                let next = self.builder.ins().iadd_imm_u(offset, 1);
                self.builder
                    .ins()
                    .jump(forward_header, &[BlockArg::Value(next)]);

                // Backwards, the block parameter is the offset right after the next byte to
                // copy.
                self.builder.switch_to_block(backward_header);
                let offset = self.builder.block_params(backward_header)[0];
                let finished = self.builder.ins().icmp_imm_u(IntCC::Equal, offset, 0);
                self.builder
                    .ins()
                    .brif(finished, done, &[], backward_body, &[]);
                self.builder.switch_to_block(backward_body);
                let next = self.builder.ins().iadd_imm_u(offset, -1);
                let src_ptr = self.builder.ins().iadd(src, next);
                let byte = self
                    .builder
                    .ins()
                    .uload8(i32t, MemFlagsData::new(), src_ptr, 0);
                let dst_ptr = self.builder.ins().iadd(dst, next);
                self.builder
                    .ins()
                    .istore8(MemFlagsData::new(), byte, dst_ptr, 0);
                self.builder
                    .ins()
                    .jump(backward_header, &[BlockArg::Value(next)]);

                self.builder.switch_to_block(done);
            }

            Operator::MemoryInit { data_index, .. } => {
                let len = self.stack.pop().unwrap_or_else(|| unreachable!());
                let src = self.stack.pop().unwrap_or_else(|| unreachable!());
                let dst = self.stack.pop().unwrap_or_else(|| unreachable!());
                let len = self.builder.ins().uextend(i64t, len);
                let src = self.builder.ins().uextend(i64t, src);
                // Both ranges are checked before anything is written, as required by the
                // specification.
                let dst = self.mem_range(dst, len);
                let segment = self.data_segment(data_index);
                let segment_len = self.builder.ins().load(
                    i64t,
                    MemFlagsData::trusted(),
                    segment,
                    offset_of!(DataSegmentInfo, len) as i32,
                );
                // Can't overflow, as `src` and `len` both fit in 32 bits.
                let src_end = self.builder.ins().iadd(src, len);
                let oob = self
                    .builder
                    .ins()
                    .icmp(IntCC::UnsignedGreaterThan, src_end, segment_len);
                self.trap_if(oob, STATUS_TRAP_OUT_OF_BOUNDS);
                let segment_base = self.builder.ins().load(
                    i64t,
                    MemFlagsData::trusted(),
                    segment,
                    offset_of!(DataSegmentInfo, base) as i32,
                );
                let src = self.builder.ins().iadd(segment_base, src);

                // Copies one byte at a time. The segment never overlaps with the memory. The block
                // parameter is the offset of the next byte to copy.
                let header = self.create_block_with_params(&[i64t]);
                let body = self.builder.create_block();
                let done = self.builder.create_block();
                let zero = self.builder.ins().iconst(i64t, 0);
                self.builder.ins().jump(header, &[BlockArg::Value(zero)]);
                self.builder.switch_to_block(header);
                let offset = self.builder.block_params(header)[0];
                let finished = self.builder.ins().icmp(IntCC::Equal, offset, len);
                self.builder.ins().brif(finished, done, &[], body, &[]);
                self.builder.switch_to_block(body);
                let src_ptr = self.builder.ins().iadd(src, offset);
                let byte = self
                    .builder
                    .ins()
                    .uload8(i32t, MemFlagsData::new(), src_ptr, 0);
                let dst_ptr = self.builder.ins().iadd(dst, offset);
                self.builder
                    .ins()
                    .istore8(MemFlagsData::new(), byte, dst_ptr, 0);
                let next = self.builder.ins().iadd_imm_u(offset, 1);
                self.builder.ins().jump(header, &[BlockArg::Value(next)]);
                self.builder.switch_to_block(done);
            }
            Operator::DataDrop { data_index } => {
                let segment = self.data_segment(data_index);
                let zero = self.builder.ins().iconst(i64t, 0);
                self.builder.ins().store(
                    MemFlagsData::trusted(),
                    zero,
                    segment,
                    offset_of!(DataSegmentInfo, len) as i32,
                );
            }

            Operator::AtomicFence => {
                self.builder.ins().fence();
            }
            Operator::I32AtomicLoad8U { memarg } => {
                let ptr = self.atomic_addr(&memarg, 1);
                let value = self
                    .builder
                    .ins()
                    .atomic_load(types::I8, MemFlagsData::new(), ptr);
                let value = self.builder.ins().uextend(i32t, value);
                self.stack.push(value);
            }
            Operator::I32AtomicStore8 { memarg } => {
                let value = self.stack.pop().unwrap_or_else(|| unreachable!());
                let ptr = self.atomic_addr(&memarg, 1);
                let value = self.builder.ins().ireduce(types::I8, value);
                self.builder
                    .ins()
                    .atomic_store(MemFlagsData::new(), value, ptr);
            }
            Operator::I32AtomicRmw8AddU { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::Add, types::I8, i32t)
            }
            Operator::I32AtomicRmw8SubU { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::Sub, types::I8, i32t)
            }
            Operator::I32AtomicRmw8AndU { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::And, types::I8, i32t)
            }
            Operator::I32AtomicRmw8OrU { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::Or, types::I8, i32t)
            }
            Operator::I32AtomicRmw8XorU { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::Xor, types::I8, i32t)
            }
            Operator::I32AtomicRmw8XchgU { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::Xchg, types::I8, i32t)
            }
            Operator::I32AtomicRmw8CmpxchgU { memarg } => {
                self.atomic_cmpxchg(&memarg, types::I8, i32t)
            }
            Operator::I32AtomicLoad16U { memarg } => {
                let ptr = self.atomic_addr(&memarg, 2);
                let value = self
                    .builder
                    .ins()
                    .atomic_load(types::I16, MemFlagsData::new(), ptr);
                let value = self.builder.ins().uextend(i32t, value);
                self.stack.push(value);
            }
            Operator::I32AtomicStore16 { memarg } => {
                let value = self.stack.pop().unwrap_or_else(|| unreachable!());
                let ptr = self.atomic_addr(&memarg, 2);
                let value = self.builder.ins().ireduce(types::I16, value);
                self.builder
                    .ins()
                    .atomic_store(MemFlagsData::new(), value, ptr);
            }
            Operator::I32AtomicRmw16AddU { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::Add, types::I16, i32t)
            }
            Operator::I32AtomicRmw16SubU { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::Sub, types::I16, i32t)
            }
            Operator::I32AtomicRmw16AndU { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::And, types::I16, i32t)
            }
            Operator::I32AtomicRmw16OrU { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::Or, types::I16, i32t)
            }
            Operator::I32AtomicRmw16XorU { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::Xor, types::I16, i32t)
            }
            Operator::I32AtomicRmw16XchgU { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::Xchg, types::I16, i32t)
            }
            Operator::I32AtomicRmw16CmpxchgU { memarg } => {
                self.atomic_cmpxchg(&memarg, types::I16, i32t)
            }
            Operator::I32AtomicLoad { memarg } => {
                let ptr = self.atomic_addr(&memarg, 4);
                let value = self
                    .builder
                    .ins()
                    .atomic_load(types::I32, MemFlagsData::new(), ptr);
                self.stack.push(value);
            }
            Operator::I32AtomicStore { memarg } => {
                let value = self.stack.pop().unwrap_or_else(|| unreachable!());
                let ptr = self.atomic_addr(&memarg, 4);
                self.builder
                    .ins()
                    .atomic_store(MemFlagsData::new(), value, ptr);
            }
            Operator::I32AtomicRmwAdd { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::Add, types::I32, i32t)
            }
            Operator::I32AtomicRmwSub { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::Sub, types::I32, i32t)
            }
            Operator::I32AtomicRmwAnd { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::And, types::I32, i32t)
            }
            Operator::I32AtomicRmwOr { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::Or, types::I32, i32t)
            }
            Operator::I32AtomicRmwXor { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::Xor, types::I32, i32t)
            }
            Operator::I32AtomicRmwXchg { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::Xchg, types::I32, i32t)
            }
            Operator::I32AtomicRmwCmpxchg { memarg } => {
                self.atomic_cmpxchg(&memarg, types::I32, i32t)
            }
            Operator::I64AtomicLoad8U { memarg } => {
                let ptr = self.atomic_addr(&memarg, 1);
                let value = self
                    .builder
                    .ins()
                    .atomic_load(types::I8, MemFlagsData::new(), ptr);
                let value = self.builder.ins().uextend(i64t, value);
                self.stack.push(value);
            }
            Operator::I64AtomicStore8 { memarg } => {
                let value = self.stack.pop().unwrap_or_else(|| unreachable!());
                let ptr = self.atomic_addr(&memarg, 1);
                let value = self.builder.ins().ireduce(types::I8, value);
                self.builder
                    .ins()
                    .atomic_store(MemFlagsData::new(), value, ptr);
            }
            Operator::I64AtomicRmw8AddU { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::Add, types::I8, i64t)
            }
            Operator::I64AtomicRmw8SubU { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::Sub, types::I8, i64t)
            }
            Operator::I64AtomicRmw8AndU { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::And, types::I8, i64t)
            }
            Operator::I64AtomicRmw8OrU { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::Or, types::I8, i64t)
            }
            Operator::I64AtomicRmw8XorU { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::Xor, types::I8, i64t)
            }
            Operator::I64AtomicRmw8XchgU { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::Xchg, types::I8, i64t)
            }
            Operator::I64AtomicRmw8CmpxchgU { memarg } => {
                self.atomic_cmpxchg(&memarg, types::I8, i64t)
            }
            Operator::I64AtomicLoad16U { memarg } => {
                let ptr = self.atomic_addr(&memarg, 2);
                let value = self
                    .builder
                    .ins()
                    .atomic_load(types::I16, MemFlagsData::new(), ptr);
                let value = self.builder.ins().uextend(i64t, value);
                self.stack.push(value);
            }
            Operator::I64AtomicStore16 { memarg } => {
                let value = self.stack.pop().unwrap_or_else(|| unreachable!());
                let ptr = self.atomic_addr(&memarg, 2);
                let value = self.builder.ins().ireduce(types::I16, value);
                self.builder
                    .ins()
                    .atomic_store(MemFlagsData::new(), value, ptr);
            }
            Operator::I64AtomicRmw16AddU { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::Add, types::I16, i64t)
            }
            Operator::I64AtomicRmw16SubU { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::Sub, types::I16, i64t)
            }
            Operator::I64AtomicRmw16AndU { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::And, types::I16, i64t)
            }
            Operator::I64AtomicRmw16OrU { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::Or, types::I16, i64t)
            }
            Operator::I64AtomicRmw16XorU { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::Xor, types::I16, i64t)
            }
            Operator::I64AtomicRmw16XchgU { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::Xchg, types::I16, i64t)
            }
            Operator::I64AtomicRmw16CmpxchgU { memarg } => {
                self.atomic_cmpxchg(&memarg, types::I16, i64t)
            }
            Operator::I64AtomicLoad32U { memarg } => {
                let ptr = self.atomic_addr(&memarg, 4);
                let value = self
                    .builder
                    .ins()
                    .atomic_load(types::I32, MemFlagsData::new(), ptr);
                let value = self.builder.ins().uextend(i64t, value);
                self.stack.push(value);
            }
            Operator::I64AtomicStore32 { memarg } => {
                let value = self.stack.pop().unwrap_or_else(|| unreachable!());
                let ptr = self.atomic_addr(&memarg, 4);
                let value = self.builder.ins().ireduce(types::I32, value);
                self.builder
                    .ins()
                    .atomic_store(MemFlagsData::new(), value, ptr);
            }
            Operator::I64AtomicRmw32AddU { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::Add, types::I32, i64t)
            }
            Operator::I64AtomicRmw32SubU { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::Sub, types::I32, i64t)
            }
            Operator::I64AtomicRmw32AndU { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::And, types::I32, i64t)
            }
            Operator::I64AtomicRmw32OrU { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::Or, types::I32, i64t)
            }
            Operator::I64AtomicRmw32XorU { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::Xor, types::I32, i64t)
            }
            Operator::I64AtomicRmw32XchgU { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::Xchg, types::I32, i64t)
            }
            Operator::I64AtomicRmw32CmpxchgU { memarg } => {
                self.atomic_cmpxchg(&memarg, types::I32, i64t)
            }
            Operator::I64AtomicLoad { memarg } => {
                let ptr = self.atomic_addr(&memarg, 8);
                let value = self
                    .builder
                    .ins()
                    .atomic_load(types::I64, MemFlagsData::new(), ptr);
                self.stack.push(value);
            }
            Operator::I64AtomicStore { memarg } => {
                let value = self.stack.pop().unwrap_or_else(|| unreachable!());
                let ptr = self.atomic_addr(&memarg, 8);
                self.builder
                    .ins()
                    .atomic_store(MemFlagsData::new(), value, ptr);
            }
            Operator::I64AtomicRmwAdd { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::Add, types::I64, i64t)
            }
            Operator::I64AtomicRmwSub { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::Sub, types::I64, i64t)
            }
            Operator::I64AtomicRmwAnd { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::And, types::I64, i64t)
            }
            Operator::I64AtomicRmwOr { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::Or, types::I64, i64t)
            }
            Operator::I64AtomicRmwXor { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::Xor, types::I64, i64t)
            }
            Operator::I64AtomicRmwXchg { memarg } => {
                self.atomic_rmw(&memarg, AtomicRmwOp::Xchg, types::I64, i64t)
            }
            Operator::I64AtomicRmwCmpxchg { memarg } => {
                self.atomic_cmpxchg(&memarg, types::I64, i64t)
            }
            Operator::MemoryAtomicWait32 { memarg } | Operator::MemoryAtomicWait64 { memarg } => {
                if !self.memory_shared {
                    let trap = self.trap_block(STATUS_TRAP_WAIT_ON_UNSHARED_MEMORY);
                    self.builder.ins().jump(trap, &[]);
                    self.reachable = false;
                    return Ok(());
                }
                let timeout = self.stack.pop().unwrap_or_else(|| unreachable!());
                let expected = self.stack.pop().unwrap_or_else(|| unreachable!());
                let (size, import_idx) = if self.builder.func.dfg.value_type(expected) == types::I32
                {
                    (4, IMPORT_IDX_ATOMIC_WAIT32)
                } else {
                    (8, IMPORT_IDX_ATOMIC_WAIT64)
                };
                let address = self.checked_atomic_wasm_addr(&memarg, size);
                self.host_instruction(import_idx, &[address, expected, timeout]);
            }
            Operator::MemoryAtomicNotify { memarg } => {
                let count = self.stack.pop().unwrap_or_else(|| unreachable!());
                let address = self.checked_atomic_wasm_addr(&memarg, 4);
                self.host_instruction(IMPORT_IDX_ATOMIC_NOTIFY, &[address, count]);
            }

            Operator::I32Const { value } => {
                let v = self.builder.ins().iconst(i32t, i64::from(value));
                self.stack.push(v);
            }
            Operator::I64Const { value } => {
                let v = self.builder.ins().iconst(i64t, value);
                self.stack.push(v);
            }

            Operator::I32Eqz | Operator::I64Eqz => {
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let c = self.builder.ins().icmp_imm_u(IntCC::Equal, a, 0);
                let v = self.builder.ins().uextend(types::I32, c);
                self.stack.push(v);
            }
            Operator::I32Eq | Operator::I64Eq => {
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let c = self.builder.ins().icmp(IntCC::Equal, a, b);
                let v = self.builder.ins().uextend(types::I32, c);
                self.stack.push(v);
            }
            Operator::I32Ne | Operator::I64Ne => {
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let c = self.builder.ins().icmp(IntCC::NotEqual, a, b);
                let v = self.builder.ins().uextend(types::I32, c);
                self.stack.push(v);
            }
            Operator::I32LtS | Operator::I64LtS => {
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let c = self.builder.ins().icmp(IntCC::SignedLessThan, a, b);
                let v = self.builder.ins().uextend(types::I32, c);
                self.stack.push(v);
            }
            Operator::I32LtU | Operator::I64LtU => {
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let c = self.builder.ins().icmp(IntCC::UnsignedLessThan, a, b);
                let v = self.builder.ins().uextend(types::I32, c);
                self.stack.push(v);
            }
            Operator::I32GtS | Operator::I64GtS => {
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let c = self.builder.ins().icmp(IntCC::SignedGreaterThan, a, b);
                let v = self.builder.ins().uextend(types::I32, c);
                self.stack.push(v);
            }
            Operator::I32GtU | Operator::I64GtU => {
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let c = self.builder.ins().icmp(IntCC::UnsignedGreaterThan, a, b);
                let v = self.builder.ins().uextend(types::I32, c);
                self.stack.push(v);
            }
            Operator::I32LeS | Operator::I64LeS => {
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let c = self.builder.ins().icmp(IntCC::SignedLessThanOrEqual, a, b);
                let v = self.builder.ins().uextend(types::I32, c);
                self.stack.push(v);
            }
            Operator::I32LeU | Operator::I64LeU => {
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let c = self
                    .builder
                    .ins()
                    .icmp(IntCC::UnsignedLessThanOrEqual, a, b);
                let v = self.builder.ins().uextend(types::I32, c);
                self.stack.push(v);
            }
            Operator::I32GeS | Operator::I64GeS => {
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let c = self
                    .builder
                    .ins()
                    .icmp(IntCC::SignedGreaterThanOrEqual, a, b);
                let v = self.builder.ins().uextend(types::I32, c);
                self.stack.push(v);
            }
            Operator::I32GeU | Operator::I64GeU => {
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let c = self
                    .builder
                    .ins()
                    .icmp(IntCC::UnsignedGreaterThanOrEqual, a, b);
                let v = self.builder.ins().uextend(types::I32, c);
                self.stack.push(v);
            }

            Operator::I32Clz | Operator::I64Clz => {
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().clz(a);
                self.stack.push(v);
            }
            Operator::I32Ctz | Operator::I64Ctz => {
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().ctz(a);
                self.stack.push(v);
            }
            Operator::I32Popcnt | Operator::I64Popcnt => {
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().popcnt(a);
                self.stack.push(v);
            }
            Operator::I32Add | Operator::I64Add => {
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().iadd(a, b);
                self.stack.push(v);
            }
            Operator::I32Sub | Operator::I64Sub => {
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().isub(a, b);
                self.stack.push(v);
            }
            Operator::I32Mul | Operator::I64Mul => {
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().imul(a, b);
                self.stack.push(v);
            }
            // Division by zero and overflow are checked explicitly. Cranelift's division and
            // remainder also check them, but these checks are never reached.
            // `srem(INT_MIN, -1)` returns 0 in Cranelift, which matches Wasm semantics.
            Operator::I32DivS | Operator::I64DivS => {
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let is_zero = self.builder.ins().icmp_imm_u(IntCC::Equal, b, 0);
                self.trap_if(is_zero, STATUS_TRAP_DIVISION_BY_ZERO);
                let min = if self.builder.func.dfg.value_type(a) == i32t {
                    i64::from(i32::MIN)
                } else {
                    i64::MIN
                };
                let a_is_min = self.builder.ins().icmp_imm_u(IntCC::Equal, a, min);
                let b_is_minus_one = self.builder.ins().icmp_imm_u(IntCC::Equal, b, -1);
                let overflow = self.builder.ins().band(a_is_min, b_is_minus_one);
                self.trap_if(overflow, STATUS_TRAP_INTEGER_OVERFLOW);
                let v = self.builder.ins().sdiv(a, b);
                self.stack.push(v);
            }
            Operator::I32DivU | Operator::I64DivU => {
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let is_zero = self.builder.ins().icmp_imm_u(IntCC::Equal, b, 0);
                self.trap_if(is_zero, STATUS_TRAP_DIVISION_BY_ZERO);
                let v = self.builder.ins().udiv(a, b);
                self.stack.push(v);
            }
            Operator::I32RemS | Operator::I64RemS => {
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let is_zero = self.builder.ins().icmp_imm_u(IntCC::Equal, b, 0);
                self.trap_if(is_zero, STATUS_TRAP_DIVISION_BY_ZERO);
                let v = self.builder.ins().srem(a, b);
                self.stack.push(v);
            }
            Operator::I32RemU | Operator::I64RemU => {
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let is_zero = self.builder.ins().icmp_imm_u(IntCC::Equal, b, 0);
                self.trap_if(is_zero, STATUS_TRAP_DIVISION_BY_ZERO);
                let v = self.builder.ins().urem(a, b);
                self.stack.push(v);
            }
            Operator::I32And | Operator::I64And => {
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().band(a, b);
                self.stack.push(v);
            }
            Operator::I32Or | Operator::I64Or => {
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().bor(a, b);
                self.stack.push(v);
            }
            Operator::I32Xor | Operator::I64Xor => {
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().bxor(a, b);
                self.stack.push(v);
            }
            // Cranelift masks the shift amount, like Wasm does.
            Operator::I32Shl | Operator::I64Shl => {
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().ishl(a, b);
                self.stack.push(v);
            }
            Operator::I32ShrS | Operator::I64ShrS => {
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().sshr(a, b);
                self.stack.push(v);
            }
            Operator::I32ShrU | Operator::I64ShrU => {
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().ushr(a, b);
                self.stack.push(v);
            }
            Operator::I32Rotl | Operator::I64Rotl => {
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().rotl(a, b);
                self.stack.push(v);
            }
            Operator::I32Rotr | Operator::I64Rotr => {
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().rotr(a, b);
                self.stack.push(v);
            }

            Operator::I32WrapI64 => {
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().ireduce(i32t, a);
                self.stack.push(v);
            }
            Operator::I64ExtendI32S => {
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().sextend(i64t, a);
                self.stack.push(v);
            }
            Operator::I64ExtendI32U => {
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().uextend(i64t, a);
                self.stack.push(v);
            }
            Operator::I32Extend8S => {
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.builder.ins().ireduce(types::I8, a);
                let v = self.builder.ins().sextend(i32t, a);
                self.stack.push(v);
            }
            Operator::I32Extend16S => {
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.builder.ins().ireduce(types::I16, a);
                let v = self.builder.ins().sextend(i32t, a);
                self.stack.push(v);
            }
            Operator::I64Extend8S => {
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.builder.ins().ireduce(types::I8, a);
                let v = self.builder.ins().sextend(i64t, a);
                self.stack.push(v);
            }
            Operator::I64Extend16S => {
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.builder.ins().ireduce(types::I16, a);
                let v = self.builder.ins().sextend(i64t, a);
                self.stack.push(v);
            }
            Operator::I64Extend32S => {
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.builder.ins().ireduce(i32t, a);
                let v = self.builder.ins().sextend(i64t, a);
                self.stack.push(v);
            }

            Operator::F32Load { memarg } => {
                self.load(&memarg, 4, |b, f, p| b.ins().load(types::F32, f, p, 0))
            }
            Operator::F64Load { memarg } => {
                self.load(&memarg, 8, |b, f, p| b.ins().load(types::F64, f, p, 0))
            }
            Operator::F32Store { memarg } => self.store(&memarg, 4, |b, f, v, p| {
                b.ins().store(f, v, p, 0);
            }),
            Operator::F64Store { memarg } => self.store(&memarg, 8, |b, f, v, p| {
                b.ins().store(f, v, p, 0);
            }),

            Operator::F32Const { value } => {
                let v = self.builder.ins().f32const(Ieee32::with_bits(value.bits()));
                self.stack.push(v);
            }
            Operator::F64Const { value } => {
                let v = self.builder.ins().f64const(Ieee64::with_bits(value.bits()));
                self.stack.push(v);
            }

            // Cranelift's `ne` is true if the operands are unordered, like Wasm's `ne`, while
            // the other conditions are false if the operands are unordered, like in Wasm.
            Operator::F32Eq
            | Operator::F64Eq
            | Operator::F32Ne
            | Operator::F64Ne
            | Operator::F32Lt
            | Operator::F64Lt
            | Operator::F32Gt
            | Operator::F64Gt
            | Operator::F32Le
            | Operator::F64Le
            | Operator::F32Ge
            | Operator::F64Ge => {
                let cond = match op {
                    Operator::F32Eq | Operator::F64Eq => FloatCC::Equal,
                    Operator::F32Ne | Operator::F64Ne => FloatCC::NotEqual,
                    Operator::F32Lt | Operator::F64Lt => FloatCC::LessThan,
                    Operator::F32Gt | Operator::F64Gt => FloatCC::GreaterThan,
                    Operator::F32Le | Operator::F64Le => FloatCC::LessThanOrEqual,
                    _ => FloatCC::GreaterThanOrEqual,
                };
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let c = self.builder.ins().fcmp(cond, a, b);
                let v = self.builder.ins().uextend(i32t, c);
                self.stack.push(v);
            }

            Operator::F32Abs | Operator::F64Abs => {
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().fabs(a);
                self.stack.push(v);
            }
            Operator::F32Neg | Operator::F64Neg => {
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().fneg(a);
                self.stack.push(v);
            }
            Operator::F32Ceil | Operator::F64Ceil => {
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().ceil(a);
                self.stack.push(v);
            }
            Operator::F32Floor | Operator::F64Floor => {
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().floor(a);
                self.stack.push(v);
            }
            Operator::F32Trunc | Operator::F64Trunc => {
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().trunc(a);
                self.stack.push(v);
            }
            // Cranelift's `nearest` rounds to the nearest integer, ties to even, like Wasm.
            Operator::F32Nearest | Operator::F64Nearest => {
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().nearest(a);
                self.stack.push(v);
            }
            Operator::F32Sqrt | Operator::F64Sqrt => {
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().sqrt(a);
                self.stack.push(v);
            }
            Operator::F32Add | Operator::F64Add => {
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().fadd(a, b);
                self.stack.push(v);
            }
            Operator::F32Sub | Operator::F64Sub => {
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().fsub(a, b);
                self.stack.push(v);
            }
            Operator::F32Mul | Operator::F64Mul => {
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().fmul(a, b);
                self.stack.push(v);
            }
            Operator::F32Div | Operator::F64Div => {
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().fdiv(a, b);
                self.stack.push(v);
            }
            // Cranelift's `fmin` and `fmax` propagate NaNs and order `-0.0` before `0.0`, like
            // Wasm.
            Operator::F32Min | Operator::F64Min => {
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().fmin(a, b);
                self.stack.push(v);
            }
            Operator::F32Max | Operator::F64Max => {
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().fmax(a, b);
                self.stack.push(v);
            }
            Operator::F32Copysign | Operator::F64Copysign => {
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().fcopysign(a, b);
                self.stack.push(v);
            }

            Operator::I32TruncF32S
            | Operator::I32TruncF64S
            | Operator::I32TruncF32U
            | Operator::I32TruncF64U
            | Operator::I64TruncF32S
            | Operator::I64TruncF64S
            | Operator::I64TruncF32U
            | Operator::I64TruncF64U => {
                let (int_ty, signed) = match op {
                    Operator::I32TruncF32S | Operator::I32TruncF64S => (i32t, true),
                    Operator::I32TruncF32U | Operator::I32TruncF64U => (i32t, false),
                    Operator::I64TruncF32S | Operator::I64TruncF64S => (i64t, true),
                    _ => (i64t, false),
                };
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let is_nan = self.builder.ins().fcmp(FloatCC::Unordered, a, a);
                self.trap_if(is_nan, STATUS_TRAP_INVALID_CONVERSION);
                // The bounds are checked in `f64`, as every `f32` can be converted to an `f64`
                // without loss. The conversion is valid if and only if the input truncated
                // towards zero fits in the integer type. All the bounds below are exactly
                // representable as `f64`s.
                // For `i64`, the lower bound is inclusive, as no `f64` lies strictly between
                // `-2^63 - 1` and `-2^63`.
                let wide = if self.builder.func.dfg.value_type(a) == types::F32 {
                    self.builder.ins().fpromote(types::F64, a)
                } else {
                    a
                };
                let (low_cond, low, high) = match (int_ty == i64t, signed) {
                    (false, true) => (FloatCC::LessThanOrEqual, -2147483649.0, 2147483648.0),
                    (false, false) => (FloatCC::LessThanOrEqual, -1.0, 4294967296.0),
                    (true, true) => (
                        FloatCC::LessThan,
                        -9223372036854775808.0,
                        9223372036854775808.0,
                    ),
                    (true, false) => (FloatCC::LessThanOrEqual, -1.0, 18446744073709551616.0),
                };
                let low = self.builder.ins().f64const(Ieee64::with_float(low));
                let high = self.builder.ins().f64const(Ieee64::with_float(high));
                let too_low = self.builder.ins().fcmp(low_cond, wide, low);
                let too_high = self
                    .builder
                    .ins()
                    .fcmp(FloatCC::GreaterThanOrEqual, wide, high);
                let overflow = self.builder.ins().bor(too_low, too_high);
                self.trap_if(overflow, STATUS_TRAP_INTEGER_OVERFLOW);
                // The saturating conversions don't contain any trap, and give the same result
                // as the trapping ones for the inputs that remain.
                let v = if signed {
                    self.builder.ins().fcvt_to_sint_sat(int_ty, a)
                } else {
                    self.builder.ins().fcvt_to_uint_sat(int_ty, a)
                };
                self.stack.push(v);
            }
            // Cranelift's saturating conversions convert NaNs to 0, like Wasm.
            Operator::I32TruncSatF32S | Operator::I32TruncSatF64S => {
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().fcvt_to_sint_sat(i32t, a);
                self.stack.push(v);
            }
            Operator::I32TruncSatF32U | Operator::I32TruncSatF64U => {
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().fcvt_to_uint_sat(i32t, a);
                self.stack.push(v);
            }
            Operator::I64TruncSatF32S | Operator::I64TruncSatF64S => {
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().fcvt_to_sint_sat(i64t, a);
                self.stack.push(v);
            }
            Operator::I64TruncSatF32U | Operator::I64TruncSatF64U => {
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().fcvt_to_uint_sat(i64t, a);
                self.stack.push(v);
            }
            Operator::F32ConvertI32S | Operator::F32ConvertI64S => {
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().fcvt_from_sint(types::F32, a);
                self.stack.push(v);
            }
            Operator::F32ConvertI32U | Operator::F32ConvertI64U => {
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().fcvt_from_uint(types::F32, a);
                self.stack.push(v);
            }
            Operator::F64ConvertI32S | Operator::F64ConvertI64S => {
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().fcvt_from_sint(types::F64, a);
                self.stack.push(v);
            }
            Operator::F64ConvertI32U | Operator::F64ConvertI64U => {
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().fcvt_from_uint(types::F64, a);
                self.stack.push(v);
            }
            Operator::F32DemoteF64 => {
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().fdemote(types::F32, a);
                self.stack.push(v);
            }
            Operator::F64PromoteF32 => {
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().fpromote(types::F64, a);
                self.stack.push(v);
            }
            Operator::I32ReinterpretF32 => {
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().bitcast(i32t, MemFlagsData::new(), a);
                self.stack.push(v);
            }
            Operator::I64ReinterpretF64 => {
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().bitcast(i64t, MemFlagsData::new(), a);
                self.stack.push(v);
            }
            Operator::F32ReinterpretI32 => {
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self
                    .builder
                    .ins()
                    .bitcast(types::F32, MemFlagsData::new(), a);
                self.stack.push(v);
            }
            Operator::F64ReinterpretI64 => {
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self
                    .builder
                    .ins()
                    .bitcast(types::F64, MemFlagsData::new(), a);
                self.stack.push(v);
            }

            _ => return Err(Error::Unsupported("operator")),
        }

        Ok(())
    }
}
