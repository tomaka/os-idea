//! Minimal WebAssembly virtual machine.
//!
//! Parses a Wasm module with `wasmparser`, translates every function to Cranelift IR by hand
//! (using `cranelift-frontend`), compiles it to x86-64 machine code with `cranelift-codegen`,
//! and executes it directly.
//!
//! Supported subset:
//!
//! - Function imports only, each with at most four parameters and at most one result. No start
//!   function.
//! - Only `i32` and `i64` value types (no floats, no SIMD, no references).
//! - Control flow (`block`, `loop`, `if`/`else`, `br`, `br_if`, `br_table`, `return`,
//!   `unreachable`), direct and indirect calls, locals, globals, all integer arithmetic.
//! - At most one linear memory, with explicit bounds checks.
//! - Any number of non-imported `funcref` tables, initialized by active element segments and
//!   only accessible through `call_indirect`. As no instruction can modify them, their content
//!   is shared between all the instances of a module.
//!
//! # Execution model
//!
//! Every [`Instance`] owns a native stack, separate from the stack of the host, on which the
//! Wasm code runs.
//!
//! Execution of the Wasm code switches back to the host stack when:
//!
//! - The called function returns.
//! - The Wasm code calls an imported function. The host gets a [`RunOutcome::ImportCall`] and
//!   can later continue the execution with [`Instance::resume`].
//! - The Wasm code executes `memory.grow`. The host gets a [`RunOutcome::MemoryGrow`], can
//!   grow the memory with [`Instance::grow_memory`], and can later continue the execution with
//!   [`Instance::resume`].
//! - The Wasm code traps. Cranelift compiles traps into `ud2` instructions or relies on the
//!   CPU raising an exception. The resulting `SIGILL`, `SIGFPE` or `SIGSEGV` is caught by a
//!   signal handler (see [`install_trap_handlers`]) that redirects the execution to a routine
//!   that abandons the Wasm stack and jumps back to the host stack.
//!
//! The memory of the compiled code, of the native stacks, and of the linear memories is
//! obtained from implementations of [`Allocator`] passed by the user. [`Instance::grow_memory`]
//! calls [`Allocator::grow_zeroed`] on the allocator of the linear memory of the instance.
//!
//! The allocator of the native stacks is wrapped in a [`WithStackGuard`], so that a stack
//! overflow faults in the guard region below the stack instead of overwriting the memory located
//! there. Such a fault is reported as [`Trap::StackOverflow`] if it happens in the Wasm code.

use core::{
    alloc::{Allocator, Layout},
    arch::global_asm,
    cell::Cell,
    fmt,
    marker::PhantomData,
    mem::{self, offset_of, MaybeUninit},
    pin::Pin,
    ptr::{self, NonNull},
    slice,
};
use std::collections::BTreeMap;

use crate::alloc_stack_guard::{self, WithStackGuard};

mod stack_switch;

use arrayvec::ArrayVec;
use cranelift_codegen::{
    binemit::Reloc,
    control::ControlPlane,
    ir::{
        self, condcodes::IntCC, types, AbiParam, BlockArg, BlockCall, ExtFuncData, ExternalName,
        InstBuilder, JumpTableData, MemFlagsData, Signature, TrapCode, UserExternalName,
        UserFuncName,
    },
    isa::{CallConv, OwnedTargetIsa},
    settings::{self, Configurable as _},
    Context, FinalizedRelocTarget,
};
use cranelift_frontend::{FunctionBuilder, FunctionBuilderContext, Variable};
use wasmparser::{BlockType, FuncType, Operator, Payload, ValType};

/// Size of a Wasm memory page in bytes.
const WASM_PAGE_SIZE: u64 = 65536;

/// Namespace of the [`UserExternalName`]s that designate Wasm functions.
const NAMESPACE_WASM_FUNC: u32 = 0;
/// Namespace of the [`UserExternalName`]s that designate trampolines.
const NAMESPACE_TRAMPOLINE: u32 = 1;
/// Namespace of the [`UserExternalName`]s that designate routines of the host:
/// [`stack_switch::stack_switch_yield`] at index 0.
const NAMESPACE_HOST: u32 = 2;

/// Layout of the native stack of each instance.
const STACK_LAYOUT: Layout = match Layout::from_size_align(1024 * 1024, 16) {
    Ok(layout) => layout,
    Err(_) => panic!(),
};
/// Alignment of the allocations of the linear memory of each instance.
const MEMORY_ALIGN: usize = 16;
/// Size in bytes of the alternate signal stack, if one has to be allocated.
const SIGNAL_STACK_SIZE: usize = 64 * 1024;

/// Value written by the compiled code to the `import_idx` field of the [`VmCtx`] before
/// yielding, in order to indicate that it executes `memory.grow` rather than calling an import.
/// Can never be a valid function index, as the validator limits the number of functions.
const IMPORT_IDX_MEMORY_GROW: u32 = u32::MAX;

thread_local! {
    /// Context of the instance currently executing Wasm code on this thread, or null if none.
    ///
    /// Read by the signal handler in order to determine whether a fault comes from Wasm code.
    static CURRENT_VMCTX: Cell<*mut VmCtx> = const { Cell::new(ptr::null_mut()) };
}

/// A Wasm value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Value {
    I32(i32),
    I64(i64),
}

/// Type of a Wasm value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ValueType {
    I32,
    I64,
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
    /// The requested export doesn't exist or isn't a function.
    NoSuchExport,
    /// The parameters passed to [`Instance::call`] or [`Instance::resume`] don't match the
    /// function signature.
    BadArgs,
    /// [`Instance::resume`] was called while no execution is suspended.
    NotSuspended,
    /// Failed to install the signal handlers.
    SignalHandlers,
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
    /// The native stack of the instance is exhausted.
    StackOverflow,
    /// The index passed to `call_indirect` is out of the bounds of the table.
    TableOutOfBounds,
    /// The table element designated by `call_indirect` is null.
    IndirectCallToNull,
    /// The function designated by `call_indirect` doesn't have the expected signature.
    BadSignature,
    /// The Wasm code has faulted for an unknown reason. Indicates a bug in the VM.
    Unknown,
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
            Error::NoSuchExport => write!(f, "no such exported function"),
            Error::BadArgs => write!(f, "arguments don't match the function signature"),
            Error::NotSuspended => write!(f, "no execution is suspended"),
            Error::SignalHandlers => write!(f, "failed to install the signal handlers"),
            Error::Trap(trap) => write!(f, "Wasm trap: {trap:?}"),
        }
    }
}

/// Context passed as hidden first parameter to every compiled function.
#[repr(C)]
struct VmCtx {
    /// Linear memory, allocated with the `memory_allocator` of the [`Instance`],
    /// [`MEMORY_ALIGN`] and a size of `mem_len`.
    mem_base: NonNull<u8>,
    /// Size in bytes of the linear memory. Always a multiple of [`WASM_PAGE_SIZE`].
    mem_len: u64,
    /// Maximum number of pages of the linear memory. At most 65536.
    mem_max_pages: u64,
    globals: *mut u64,
    /// Buffer used to pass parameters and results between the host and the Wasm code.
    values: *mut u64,
    /// Index of the import called by the Wasm code, or [`IMPORT_IDX_MEMORY_GROW`], written by
    /// the compiled code before it yields.
    import_idx: u32,
    /// Signature of each function of the module, imported functions first.
    funcs: *const FuncSig,
    /// Each table of the module. Points to the `table_infos` field of the [`Module`].
    tables: *const TableInfo,
    /// Signal number of the latest trap, written by the signal handler.
    trap_signal: u32,
    /// Instruction pointer of the latest trap, written by the signal handler.
    trap_pc: u64,
    /// Faulting address of the latest trap, written by the signal handler.
    trap_addr: u64,
    /// Pointer to the [`stack_switch::Context`] of the [`Instance`], in which the Wasm code runs
    /// as the fiber. Cast to `*mut ()`, as its type depends on the stack allocator.
    stack_ctx: *mut (),
    /// Range of addresses of the compiled code of the module.
    code_start: u64,
    code_end: u64,
}

/// Location and size of a table, accessed by the compiled code.
#[repr(C)]
struct TableInfo {
    /// Pointer to the first element of the table.
    base: *const TableEntry,
    /// Number of elements of the table.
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

/// Signature of a Wasm function, restricted to the supported types.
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

    /// Cranelift signature of the compiled function: `vmctx` followed by the Wasm params.
    fn to_clif(&self) -> Signature {
        let mut sig = Signature::new(CallConv::SystemV);
        sig.params.push(AbiParam::new(types::I64));
        sig.params
            .extend(self.params.iter().map(|t| AbiParam::new(*t)));
        sig.returns
            .extend(self.results.iter().map(|t| AbiParam::new(*t)));
        sig
    }
}

fn val_type(ty: ValType) -> Result<ir::Type, Error> {
    match ty {
        ValType::I32 => Ok(types::I32),
        ValType::I64 => Ok(types::I64),
        _ => Err(Error::Unsupported("non-integer value type")),
    }
}

/// Evaluates a constant expression consisting of a single `i32.const` or `i64.const`.
fn eval_const_expr(expr: &wasmparser::ConstExpr) -> Result<Value, Error> {
    let mut reader = expr.get_operators_reader();
    let value = match reader.read()? {
        Operator::I32Const { value } => Value::I32(value),
        Operator::I64Const { value } => Value::I64(value),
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
    /// Exported functions: name => (function index, offset of the trampoline in `code`).
    exports: BTreeMap<String, (u32, usize)>,
    /// Minimum number of pages of the memory, if any.
    memory_pages: Option<u64>,
    /// Maximum number of pages of the memory. 0 if there is no memory.
    memory_max_pages: u64,
    globals: Vec<Value>,
    /// Content of each table, after initialization by the element segments. Accessed through
    /// raw pointers in `table_infos`.
    _tables: Vec<Vec<TableEntry>>,
    /// Location of each element of `tables`. Pointed to by the `tables` field of the
    /// [`VmCtx`]s.
    table_infos: Vec<TableInfo>,
    /// Active data segments: (offset in memory, bytes).
    data: Vec<(u32, Vec<u8>)>,
    /// Offset in `code` of each trapping instruction => trap code.
    traps: BTreeMap<usize, TrapCode>,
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
    pub fn build(self) -> Result<Module<TCodeAlloc>, Error> {
        let Builder {
            wasm,
            code_allocator,
        } = self;

        wasmparser::Validator::new().validate_all(wasm)?;

        let mut types = Vec::new();
        let mut imports = Vec::new();
        let mut func_types = Vec::new();
        let mut memory_pages = None;
        let mut memory_max_pages = 0;
        let mut globals = Vec::new();
        let mut exports = Vec::new();
        let mut data = Vec::new();
        let mut tables = Vec::<Vec<TableEntry>>::new();
        // Active element segments: (table index, offset in the table, function indices).
        let mut elements = Vec::<(usize, usize, Vec<Option<u32>>)>::new();
        let mut bodies = Vec::new();

        for payload in wasmparser::Parser::new(0).parse_all(wasm) {
            match payload? {
                Payload::TypeSection(reader) => {
                    for ty in reader.into_iter_err_on_gc_types() {
                        types.push(FuncSig::from_wasm(&ty?)?);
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
                        if mem.memory64 || mem.shared || mem.page_size_log2.is_some() {
                            return Err(Error::Unsupported("non-standard memory"));
                        }
                        if memory_pages.is_some() {
                            return Err(Error::Unsupported("multiple memories"));
                        }
                        memory_pages = Some(mem.initial);
                        // The validator checks that the limits are at most 65536 pages.
                        memory_max_pages = mem.maximum.unwrap_or(65536);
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
                        match segment.kind {
                            wasmparser::DataKind::Active {
                                memory_index: 0,
                                offset_expr,
                            } => {
                                let Value::I32(offset) = eval_const_expr(&offset_expr)? else {
                                    return Err(Error::Unsupported("data segment offset"));
                                };
                                data.push((offset as u32, segment.data.to_vec()));
                            }
                            _ => return Err(Error::Unsupported("passive data segment")),
                        }
                    }
                }
                Payload::CodeSectionEntry(body) => bodies.push(body),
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
                Payload::TagSection(_) => return Err(Error::Unsupported("exceptions")),
                _ => {}
            }
        }

        let funcs = func_types
            .iter()
            .map(|idx| types[*idx as usize].clone())
            .collect::<Vec<FuncSig>>();
        let values_len = funcs
            .iter()
            .map(|sig| sig.params.len().max(sig.results.len()))
            .max()
            .unwrap_or(0)
            .max(1);

        // Identifier of the signature of each type, used to check the signature of the
        // functions called with `call_indirect`. Wasm requires types to be compared
        // structurally, hence why the identifier is the index of the first identical type.
        let type_ids = types
            .iter()
            .map(|sig| {
                let first = types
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

        let isa = build_isa()?;
        let mut ctx = Context::new();
        let mut builder_ctx = FunctionBuilderContext::new();

        // Machine code of all the compiled functions, concatenated.
        let mut code = Vec::<u8>::new();
        // (namespace, index) => offset in `code`.
        let mut offsets = BTreeMap::<(u32, u32), usize>::new();
        // (offset in `code`, kind, target, addend)
        let mut relocs = Vec::<(usize, Reloc, (u32, u32), i64)>::new();
        // Offset in `code` of each trapping instruction => trap code.
        let mut traps = BTreeMap::<usize, TrapCode>::new();

        // Compile all the Wasm functions, followed with the wrappers of the imports referenced
        // by a table, followed with one trampoline per exported function.
        // Bodies are those of the non-imported functions.
        for item_idx in 0..(bodies.len() + wrapped_imports.len() + exports.len()) {
            ctx.clear();
            let (namespace, index) = if let Some(body) = bodies.get(item_idx) {
                let func_idx = imports.len() + item_idx;
                ctx.func.signature = funcs[func_idx].to_clif();
                let builder = FunctionBuilder::new(&mut ctx.func, &mut builder_ctx);
                let mut translator = Translator::new(
                    builder,
                    &types,
                    &type_ids,
                    &funcs,
                    imports.len(),
                    &globals,
                    func_idx,
                );
                translator.translate(body)?;
                translator.builder.finalize(isa.frontend_config());
                (NAMESPACE_WASM_FUNC, func_idx as u32)
            } else if let Some(&import_idx) = wrapped_imports.get(item_idx - bodies.len()) {
                // The wrapper simply passes its parameters to the import and returns its
                // result, if any.
                let func_idx = import_idx as usize;
                ctx.func.signature = funcs[func_idx].to_clif();
                let builder = FunctionBuilder::new(&mut ctx.func, &mut builder_ctx);
                let mut translator = Translator::new(
                    builder,
                    &types,
                    &type_ids,
                    &funcs,
                    imports.len(),
                    &globals,
                    func_idx,
                );
                let entry = translator
                    .builder
                    .current_block()
                    .unwrap_or_else(|| unreachable!());
                let params = translator.builder.block_params(entry)[1..].to_vec();
                translator.stack.extend(params);
                translator.translate_op(Operator::Call {
                    function_index: import_idx,
                })?;
                let results = translator.stack.clone();
                translator.builder.ins().return_(&results);
                translator.builder.seal_all_blocks();
                translator.builder.finalize(isa.frontend_config());
                (NAMESPACE_WASM_FUNC, import_idx)
            } else {
                let export_idx = item_idx - bodies.len() - wrapped_imports.len();
                let func_idx = exports[export_idx].1;
                if (func_idx as usize) < imports.len() {
                    return Err(Error::Unsupported("re-exported import"));
                }
                build_trampoline(
                    &mut ctx.func,
                    &mut builder_ctx,
                    &funcs[func_idx as usize],
                    func_idx,
                    isa.frontend_config(),
                );
                (NAMESPACE_TRAMPOLINE, export_idx as u32)
            };
            ctx.func.name = UserFuncName::user(namespace, index);

            let compiled = ctx
                .compile(&*isa, &mut ControlPlane::default())
                .map_err(|_| Error::Compile)?;

            while code.len() % 16 != 0 {
                code.push(0xcc); // int3
            }
            let base = code.len();
            code.extend_from_slice(compiled.code_buffer());
            offsets.insert((namespace, index), base);
            let compiled_relocs = compiled.buffer.relocs().to_vec();
            for trap in compiled.buffer.traps() {
                traps.insert(base + trap.offset as usize, trap.code);
            }

            for reloc in compiled_relocs {
                let target = match &reloc.target {
                    FinalizedRelocTarget::ExternalName(ExternalName::User(name)) => {
                        let name = &ctx.func.params.user_named_funcs()[*name];
                        (name.namespace, name.index)
                    }
                    _ => return Err(Error::Unsupported("relocation target")),
                };
                relocs.push((
                    base + reloc.offset as usize,
                    reloc.kind,
                    target,
                    reloc.addend,
                ));
            }
        }

        // Copy the code to executable memory and resolve the relocations.
        // Functions are aligned on 16 bytes relative to the start of the code.
        let code_layout =
            Layout::from_size_align(code.len().max(1), 16).map_err(|_| Error::Allocation)?;
        let code_mem = code_allocator
            .allocate(code_layout)
            .map_err(|_| Error::Allocation)?
            .cast::<u8>();
        let code_base = code_mem.as_ptr() as usize;
        unsafe {
            ptr::copy_nonoverlapping(code.as_ptr(), code_mem.as_ptr(), code.len());
        }

        for (offset, kind, target, addend) in relocs {
            let target_addr = if target == (NAMESPACE_HOST, 0) {
                (stack_switch::stack_switch_yield as *const ()).addr() as i64 + addend
            } else {
                (code_base + offsets[&target]) as i64 + addend
            };
            let at = unsafe { code_mem.as_ptr().add(offset) };
            match kind {
                Reloc::X86CallPCRel4 | Reloc::X86PCRel4 => {
                    let delta = target_addr - (code_base + offset) as i64;
                    let delta = i32::try_from(delta).map_err(|_| Error::Compile)?;
                    unsafe { ptr::write_unaligned(at as *mut i32, delta) };
                }
                Reloc::Abs8 => unsafe { ptr::write_unaligned(at as *mut i64, target_addr) },
                _ => return Err(Error::Unsupported("relocation kind")),
            }
        }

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
            .enumerate()
            .map(|(export_idx, (name, func_idx))| {
                let offset = offsets[&(NAMESPACE_TRAMPOLINE, export_idx as u32)];
                (name, (func_idx, offset))
            })
            .collect();

        Ok(Module {
            code: code_mem,
            code_layout,
            code_allocator,
            funcs,
            imports,
            exports,
            memory_pages,
            memory_max_pages,
            globals,
            _tables: tables,
            table_infos,
            data,
            traps,
            values_len,
        })
    }
}

impl<TCodeAlloc: Allocator> Module<TCodeAlloc> {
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
        // `FuncSig`s are built with `val_type`, which only produces these two types.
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
    // Makes sure that functions with a large stack frame can't skip over the guard region.
    flags
        .set("enable_probestack", "true")
        .map_err(|_| Error::Compile)?;
    flags
        .set("probestack_strategy", "inline")
        .map_err(|_| Error::Compile)?;
    flags
        .set("enable_multi_ret_implicit_sret", "true")
        .map_err(|_| Error::Compile)?;
    cranelift_codegen::isa::lookup(target_lexicon::triple!("x86_64"))
        .map_err(|_| Error::Compile)?
        .finish(settings::Flags::new(flags))
        .map_err(|_| Error::Compile)
}

/// Builds a function `extern "sysv64" fn(vmctx: *mut VmCtx, values: *mut u64)` that reads the
/// parameters from `values`, calls the given Wasm function, then writes back the results into
/// `values`.
fn build_trampoline(
    func: &mut ir::Function,
    builder_ctx: &mut FunctionBuilderContext,
    sig: &FuncSig,
    func_idx: u32,
    frontend_config: cranelift_codegen::isa::TargetFrontendConfig,
) {
    let mut tramp_sig = Signature::new(CallConv::SystemV);
    tramp_sig.params.push(AbiParam::new(types::I64));
    tramp_sig.params.push(AbiParam::new(types::I64));
    func.signature = tramp_sig;

    let mut builder = FunctionBuilder::new(func, builder_ctx);
    let callee = import_wasm_func(&mut builder, sig, func_idx);

    let entry = builder.create_block();
    builder.append_block_params_for_function_params(entry);
    builder.switch_to_block(entry);
    let vmctx = builder.block_params(entry)[0];
    let values = builder.block_params(entry)[1];

    let mut args = vec![vmctx];
    for (i, ty) in sig.params.iter().enumerate() {
        let v = builder
            .ins()
            .load(*ty, MemFlagsData::trusted(), values, (i * 8) as i32);
        args.push(v);
    }
    let call = builder.ins().call(callee, &args);
    let results = builder.inst_results(call).to_vec();
    for (i, v) in results.into_iter().enumerate() {
        builder
            .ins()
            .store(MemFlagsData::trusted(), v, values, (i * 8) as i32);
    }
    builder.ins().return_(&[]);
    builder.seal_all_blocks();
    builder.finalize(frontend_config);
}

/// Declares, in the function being built, a reference to the given Wasm function.
fn import_wasm_func(builder: &mut FunctionBuilder, sig: &FuncSig, func_idx: u32) -> ir::FuncRef {
    let signature = builder.import_signature(sig.to_clif());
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

/// Proof that the signal handlers that catch traps have been installed.
///
/// See [`install_trap_handlers`].
pub struct TrapHandlers {
    _private: (),
}

/// Layout of `struct sigaction` as expected by the `rt_sigaction` system call on x86-64.
#[repr(C)]
struct KernelSigaction {
    handler: usize,
    flags: u64,
    restorer: usize,
    mask: u64,
}

/// Layout of `stack_t` as expected by the `sigaltstack` system call on x86-64.
#[repr(C)]
struct KernelStack {
    sp: usize,
    flags: i32,
    size: usize,
}

impl KernelSigaction {
    const SIG_DFL: usize = 0;
    const SA_SIGINFO: u64 = 0x4;
    const SA_ONSTACK: u64 = 0x0800_0000;
    const SA_RESTORER: u64 = 0x0400_0000;
    const SIGILL: u32 = 4;
    const SIGFPE: u32 = 8;
    const SIGSEGV: u32 = 11;
}

/// Installs process-wide handlers for `SIGILL`, `SIGFPE` and `SIGSEGV`, which are necessary in
/// order to recover from traps in Wasm code.
///
/// Faults that don't originate from Wasm code restore the default action of the signal, which
/// terminates the process. In particular, this replaces the handler that the Rust standard
/// library installs to report stack overflows of the host.
///
/// Also makes sure that the current thread has an alternate signal stack, which is necessary
/// in order to handle stack overflows of the Wasm code. The Rust standard library normally
/// already installs one on every thread. Wasm code must only be executed on threads that have
/// an alternate signal stack.
///
/// # Safety
///
/// No other code must install handlers for these signals afterwards.
pub unsafe fn install_trap_handlers() -> Result<TrapHandlers, Error> {
    let mut current_stack = KernelStack {
        sp: 0,
        flags: 0,
        size: 0,
    };
    unsafe {
        syscalls::syscall!(
            syscalls::Sysno::sigaltstack,
            0usize,
            &raw mut current_stack as usize
        )
    }
    .map_err(|_| Error::SignalHandlers)?;
    // `SS_DISABLE` is 2.
    if current_stack.flags & 2 != 0 {
        // The alternate stack must remain valid for as long as the thread exists, hence why
        // it is leaked.
        let stack = Box::leak(vec![0u8; SIGNAL_STACK_SIZE].into_boxed_slice());
        let new_stack = KernelStack {
            sp: stack.as_mut_ptr() as usize,
            flags: 0,
            size: stack.len(),
        };
        unsafe {
            syscalls::syscall!(
                syscalls::Sysno::sigaltstack,
                &raw const new_stack as usize,
                0usize
            )
        }
        .map_err(|_| Error::SignalHandlers)?;
    }

    let action = KernelSigaction {
        handler: (trap_signal_handler as *const ()).addr(),
        flags: KernelSigaction::SA_SIGINFO
            | KernelSigaction::SA_ONSTACK
            | KernelSigaction::SA_RESTORER,
        restorer: (init_vm_sigreturn as *const ()).addr(),
        mask: 0,
    };
    for signal in [
        KernelSigaction::SIGILL,
        KernelSigaction::SIGFPE,
        KernelSigaction::SIGSEGV,
    ] {
        unsafe {
            syscalls::syscall!(
                syscalls::Sysno::rt_sigaction,
                signal,
                &raw const action as usize,
                0usize,
                8usize
            )
        }
        .map_err(|_| Error::SignalHandlers)?;
    }

    Ok(TrapHandlers { _private: () })
}

global_asm!(
    ".text",
    ".p2align 4",
    ".globl init_vm_sigreturn",
    "init_vm_sigreturn:",
    "mov eax, 15", // `rt_sigreturn`
    "syscall",
    "ud2",
);

unsafe extern "sysv64" {
    /// Executes the `rt_sigreturn` Linux system call, and never returns.
    ///
    /// Linux on x86-64 requires the `SA_RESTORER` flag, and the address of a function such as
    /// this one in the `sa_restorer` field, when a signal handler is installed with the
    /// `rt_sigaction` system call. The signal handler returns to this function, which restores
    /// the possibly modified interrupted context. This is how a signal handler can redirect
    /// the execution to [`stack_switch::stack_switch_abandon`].
    ///
    /// The `extern` declaration only exists in order to obtain the address of this symbol.
    /// Calling it as a Rust function is undefined behavior.
    fn init_vm_sigreturn();
}

/// Handler of `SIGILL`, `SIGFPE` and `SIGSEGV`.
///
/// If the fault comes from Wasm code, records the details of the fault in the `VmCtx` and
/// modifies the interrupted context so that the execution continues in
/// [`stack_switch::stack_switch_abandon`].
unsafe extern "C" fn trap_signal_handler(signal: u32, info: *mut u8, context: *mut u8) {
    // Offsets in `siginfo_t` and `ucontext_t` on x86-64 Linux.
    const SI_ADDR_OFFSET: usize = 16;
    const GREGS_OFFSET: usize = 40;
    const REG_RDI: usize = 8;
    const REG_RIP: usize = 16;

    unsafe {
        let gregs = context.add(GREGS_OFFSET).cast::<u64>();
        let pc = gregs.add(REG_RIP).read_unaligned();
        let fault_addr = info.add(SI_ADDR_OFFSET).cast::<u64>().read_unaligned();

        let vmctx = CURRENT_VMCTX.get();
        if !vmctx.is_null() && pc >= (*vmctx).code_start && pc < (*vmctx).code_end {
            (*vmctx).trap_signal = signal;
            (*vmctx).trap_pc = pc;
            (*vmctx).trap_addr = fault_addr;
            gregs
                .add(REG_RIP)
                .write_unaligned((stack_switch::stack_switch_abandon as *const ()).addr() as u64);
            gregs
                .add(REG_RDI)
                .write_unaligned((*vmctx).stack_ctx.addr() as u64);
            return;
        }

        // Not a Wasm trap. Restore the default action. The faulting instruction is executed
        // again when the handler returns, which then terminates the process.
        let action = KernelSigaction {
            handler: KernelSigaction::SIG_DFL,
            flags: 0,
            restorer: 0,
            mask: 0,
        };
        let _ = syscalls::syscall!(
            syscalls::Sysno::rt_sigaction,
            signal,
            &raw const action as usize,
            0usize,
            8usize
        );
    }
}

/// An instantiated module, with its own memory, globals, and native stack.
///
/// The native stack is allocated with `TStackAlloc`, and the linear memory with `TMemAlloc`.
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
    /// Native stack on which the Wasm code runs, allocated with [`STACK_LAYOUT`]. Whether it
    /// is initialized is indicated by `stack_ctx_state`. Its location never changes, as it is
    /// pointed to by `vmctx`.
    stack_ctx: Pin<Box<MaybeUninit<stack_switch::Context<WithStackGuard<TStackAlloc>>>>>,
    stack_ctx_state: StackCtxState<WithStackGuard<TStackAlloc>>,
    /// Allocator of the linear memory.
    memory_allocator: TMemAlloc,
    // These fields are accessed through raw pointers in `vmctx`.
    _globals: Vec<u64>,
    _values: Vec<u64>,
    _code_alloc: PhantomData<TCodeAlloc>,
}

/// State of [`Instance::stack_ctx`].
enum StackCtxState<TAlloc> {
    /// `stack_ctx` doesn't contain a [`stack_switch::Context`]. Contains the allocator to
    /// create one with.
    Uninit(TAlloc),
    /// `stack_ctx` contains a [`stack_switch::Context`].
    Init,
    /// `stack_ctx` doesn't contain a [`stack_switch::Context`], and the allocator has been lost
    /// because allocating a stack has failed.
    AllocationFailed,
}

enum InstanceState {
    /// No execution is in progress.
    Idle,
    /// The execution of `export_func` is suspended while the host executes `import`.
    Suspended { export_func: u32, import: u32 },
    /// The execution of `export_func` is suspended while the host executes `memory.grow`.
    SuspendedMemoryGrow { export_func: u32 },
}

impl<
        TModule: AsRef<Module<TCodeAlloc>>,
        TCodeAlloc: Allocator,
        TStackAlloc: Allocator,
        TMemAlloc: Allocator,
    > Instance<TModule, TCodeAlloc, TStackAlloc, TMemAlloc>
{
    /// Instantiates the given module. Its native stack is allocated with `stack_allocator`, at
    /// each call to [`Instance::call`], and its linear memory with `memory_allocator`.
    ///
    /// The stack is allocated through a [`WithStackGuard`] wrapping around `stack_allocator`,
    /// meaning that the memory obtained from `stack_allocator` must be readable and writable,
    /// and that `mprotect` must be usable on it.
    ///
    /// The linear memory is allocated with [`Allocator::allocate_zeroed`], and
    /// [`Instance::grow_memory`] calls [`Allocator::grow_zeroed`].
    pub fn new(
        module: TModule,
        _trap_handlers: &TrapHandlers,
        stack_allocator: TStackAlloc,
        memory_allocator: TMemAlloc,
    ) -> Result<Self, Error> {
        let module_ref = module.as_ref();
        let mem_len = module_ref.memory_pages.unwrap_or(0) * WASM_PAGE_SIZE;
        let mem_layout = usize::try_from(mem_len)
            .ok()
            .and_then(|size| Layout::from_size_align(size, MEMORY_ALIGN).ok())
            .ok_or(Error::Allocation)?;
        let memory = memory_allocator
            .allocate_zeroed(mem_layout)
            .map_err(|_| Error::Allocation)?
            .cast::<u8>();
        // SAFETY: `memory` was just allocated with `mem_layout`, and is only accessed through
        // this slice until the end of the loop below.
        let memory_slice = unsafe { slice::from_raw_parts_mut(memory.as_ptr(), mem_layout.size()) };
        for (offset, bytes) in &module_ref.data {
            // The validator doesn't check that data segments fit in the memory.
            let Some(dest) = usize::try_from(*offset)
                .ok()
                .and_then(|start| memory_slice.get_mut(start..)?.get_mut(..bytes.len()))
            else {
                // SAFETY: `memory` was allocated with `memory_allocator` and `mem_layout`.
                unsafe { memory_allocator.deallocate(memory, mem_layout) };
                return Err(Error::Unsupported("out-of-bounds data segment"));
            };
            dest.copy_from_slice(bytes);
        }

        let mut globals = module_ref
            .globals
            .iter()
            .map(|g| match *g {
                Value::I32(v) => u64::from(v as u32),
                Value::I64(v) => v as u64,
            })
            .collect::<Vec<u64>>();

        let mut values = vec![0u64; module_ref.values_len];

        let mut stack_ctx = Box::into_pin(Box::new_uninit());

        let code_start = module_ref.code.as_ptr() as u64;
        let vmctx = Box::into_raw(Box::new(VmCtx {
            mem_base: memory,
            mem_len,
            mem_max_pages: module_ref.memory_max_pages,
            globals: globals.as_mut_ptr(),
            values: values.as_mut_ptr(),
            import_idx: 0,
            funcs: module_ref.funcs.as_ptr(),
            tables: module_ref.table_infos.as_ptr(),
            trap_signal: 0,
            trap_pc: 0,
            trap_addr: 0,
            // SAFETY: nothing is moved out of `stack_ctx`.
            stack_ctx: (&raw mut *unsafe { Pin::get_unchecked_mut(stack_ctx.as_mut()) })
                .cast::<()>(),
            code_start,
            code_end: code_start + module_ref.code_layout.size() as u64,
        }));

        Ok(Instance {
            module,
            vmctx,
            state: InstanceState::Idle,
            stack_ctx,
            stack_ctx_state: StackCtxState::Uninit(WithStackGuard::new(stack_allocator)),
            memory_allocator,
            _globals: globals,
            _values: values,
            _code_alloc: PhantomData,
        })
    }

    /// Returns the module passed to [`Instance::new`].
    #[inline]
    pub fn module(&self) -> &TModule {
        &self.module
    }

    /// Returns the content of the linear memory. Its size is always a multiple of 65536.
    pub fn memory(&self) -> &[u8] {
        // SAFETY: the Wasm code isn't running and the memory can't be grown or freed while the
        // returned slice is alive, as `self` is borrowed. `mem_base` points to `mem_len`
        // initialized bytes.
        unsafe {
            let vmctx = &*self.vmctx;
            // The memory has been successfully allocated with this size.
            let len = usize::try_from(vmctx.mem_len).unwrap_or_else(|_| unreachable!());
            slice::from_raw_parts(vmctx.mem_base.as_ptr(), len)
        }
    }

    /// Returns the content of the linear memory. Its size is always a multiple of 65536.
    pub fn memory_mut(&mut self) -> &mut [u8] {
        // SAFETY: the Wasm code isn't running and the memory can't be grown, freed, or
        // accessed through another reference while the returned slice is alive, as `self` is
        // borrowed mutably. `mem_base` points to `mem_len` initialized bytes.
        unsafe {
            let vmctx = &*self.vmctx;
            // The memory has been successfully allocated with this size.
            let len = usize::try_from(vmctx.mem_len).unwrap_or_else(|_| unreachable!());
            slice::from_raw_parts_mut(vmctx.mem_base.as_ptr(), len)
        }
    }

    /// Starts executing the exported function with the given name.
    ///
    /// If the execution of a previous call is suspended, it is discarded.
    ///
    /// A new native stack is allocated at each call, after the previous one has been freed.
    /// Returns [`Error::Allocation`] if this allocation fails, in which case all the subsequent
    /// calls to this function also return [`Error::Allocation`].
    pub fn call(&mut self, export: &str, args: &[Value]) -> Result<RunOutcome, Error> {
        let module = self.module.as_ref();
        let (func_idx, offset) = *module.exports.get(export).ok_or(Error::NoSuchExport)?;
        self.write_values(&module.funcs[func_idx as usize].params, args)?;
        self.state = InstanceState::Idle;

        let stack_allocator =
            match mem::replace(&mut self.stack_ctx_state, StackCtxState::AllocationFailed) {
                StackCtxState::Uninit(allocator) => allocator,
                // SAFETY: `stack_ctx` contains a context, and isn't being resumed.
                StackCtxState::Init => unsafe {
                    stack_switch::Context::deinit(self.stack_ctx.as_mut())
                },
                StackCtxState::AllocationFailed => return Err(Error::Allocation),
            };

        // SAFETY: the stack context and the `VmCtx` are boxed and outlive the execution, and
        // the stack isn't used by anything else.
        // The trampoline is a function with the signature
        // `extern "sysv64" fn(*mut VmCtx, *mut u64)`, and it doesn't unwind.
        let result = unsafe {
            let trampoline = mem::transmute::<
                *const u8,
                unsafe extern "sysv64" fn(*mut VmCtx, *mut u64),
            >(module.code.add(offset).as_ptr());
            stack_switch::Context::new(
                self.stack_ctx.as_mut(),
                stack_allocator,
                STACK_LAYOUT,
                trampoline,
                self.vmctx,
                (*self.vmctx).values,
            )
        };
        if result.is_err() {
            return Err(Error::Allocation);
        }
        self.stack_ctx_state = StackCtxState::Init;

        self.run(func_idx)
    }

    /// Resumes the execution suspended in a call to an import or in `memory.grow`, passing the
    /// given return value of that import or of `memory.grow`. `result` must be `None` if the
    /// import has no result, and must be a [`Value::I32`] in the case of `memory.grow`.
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
            InstanceState::SuspendedMemoryGrow { export_func } => {
                self.write_values(&[types::I32], result.as_slice())?;
                self.run(export_func)
            }
        }
    }

    /// Grows the linear memory by `delta` pages, and returns the number of pages before the
    /// growth.
    ///
    /// The memory is grown with [`Allocator::grow_zeroed`], meaning that its content might be
    /// moved. Returns `None` and leaves the memory untouched if the new number of pages would
    /// exceed the maximum allowed by the module, or if the allocation fails.
    ///
    /// This is typically called after a [`RunOutcome::MemoryGrow`], but can be called at any
    /// time, including while the execution is suspended in a call to an import.
    pub fn grow_memory(&mut self, delta: u32) -> Option<u32> {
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
        let new_memory = unsafe {
            self.memory_allocator
                .grow_zeroed(vmctx.mem_base, old_layout, new_layout)
        }
        .ok()?;
        vmctx.mem_base = new_memory.cast::<u8>();
        vmctx.mem_len = new_len;
        Some(old_pages_u32)
    }

    /// Switches to the Wasm stack, and returns when the execution of `export_func` finishes,
    /// gets suspended, or traps.
    fn run(&mut self, export_func: u32) -> Result<RunOutcome, Error> {
        let vmctx = self.vmctx;
        let module = self.module.as_ref();

        let previous = CURRENT_VMCTX.replace(vmctx);
        // SAFETY: the stack context is created by `Instance::call` before this function is
        // called, and `self.state` tracks whether the execution is suspended.
        let outcome = unsafe {
            stack_switch::resume(
                self.stack_ctx
                    .as_mut()
                    .map_unchecked_mut(|ctx| ctx.assume_init_mut()),
            )
        };
        CURRENT_VMCTX.set(previous);

        match outcome {
            stack_switch::Outcome::Finished => {
                self.state = InstanceState::Idle;
                Ok(RunOutcome::Return(
                    self.read_values(&module.funcs[export_func as usize].results),
                ))
            }
            stack_switch::Outcome::Yielded
                if unsafe { (*vmctx).import_idx } == IMPORT_IDX_MEMORY_GROW =>
            {
                self.state = InstanceState::SuspendedMemoryGrow { export_func };
                // The compiled code has written the zero-extended delta to the first slot of
                // the values buffer, which always has at least one slot.
                let raw_delta = unsafe { (*vmctx).values.read() };
                Ok(RunOutcome::MemoryGrow {
                    delta: u32::try_from(raw_delta).unwrap_or_else(|_| unreachable!()),
                })
            }
            stack_switch::Outcome::Yielded => {
                let import = unsafe { (*vmctx).import_idx };
                self.state = InstanceState::Suspended {
                    export_func,
                    import,
                };
                Ok(RunOutcome::ImportCall {
                    import,
                    // `Builder::build` checks that all imports have at most four parameters.
                    args: self.read_values(&module.funcs[import as usize].params),
                })
            }
            stack_switch::Outcome::Abandoned => {
                self.state = InstanceState::Idle;
                let pc = unsafe { (*vmctx).trap_pc };

                let fault_addr = unsafe { (*vmctx).trap_addr };
                // SAFETY: the stack context has been created in order to run the fiber.
                let stack = unsafe { self.stack_ctx.assume_init_ref() }.stack();
                let stack_start = u64::try_from(stack.cast::<u8>().as_ptr().addr())
                    .unwrap_or_else(|_| unreachable!());
                let guard_start = stack_start
                    - u64::try_from(alloc_stack_guard::guard_size(STACK_LAYOUT))
                        .unwrap_or_else(|_| unreachable!());
                // Signal number of `SIGSEGV` on x86-64 Linux.
                if unsafe { (*vmctx).trap_signal } == 11
                    && fault_addr >= guard_start
                    && fault_addr < stack_start
                {
                    return Err(Error::Trap(Trap::StackOverflow));
                }

                let code_offset = usize::try_from(pc - module.code.as_ptr() as u64)
                    .unwrap_or_else(|_| unreachable!());
                let trap = match module.traps.get(&code_offset) {
                    Some(&TrapCode::HEAP_OUT_OF_BOUNDS) => Trap::OutOfBounds,
                    Some(&TrapCode::INTEGER_DIVISION_BY_ZERO) => Trap::DivisionByZero,
                    Some(&TrapCode::INTEGER_OVERFLOW) => Trap::IntegerOverflow,
                    Some(&TrapCode::STACK_OVERFLOW) => Trap::StackOverflow,
                    Some(code) if Some(*code) == TrapCode::user(1) => Trap::Unreachable,
                    Some(code) if Some(*code) == TrapCode::user(2) => Trap::TableOutOfBounds,
                    Some(code) if Some(*code) == TrapCode::user(3) => Trap::IndirectCallToNull,
                    Some(code) if Some(*code) == TrapCode::user(4) => Trap::BadSignature,
                    _ => Trap::Unknown,
                };
                Err(Error::Trap(trap))
            }
        }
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
                if *ty == types::I32 {
                    Value::I32(raw as u32 as i32)
                } else {
                    Value::I64(raw as i64)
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
        // The Wasm stack contains no Rust frames, so a suspended execution can simply be
        // discarded.
        if let StackCtxState::Init = self.stack_ctx_state {
            // SAFETY: `stack_ctx` contains a context, and isn't being resumed.
            drop(unsafe { stack_switch::Context::deinit(self.stack_ctx.as_mut()) });
        }
        let vmctx = unsafe { Box::from_raw(self.vmctx) };
        // The memory was successfully allocated or grown with this layout.
        let mem_layout = Layout::from_size_align(
            usize::try_from(vmctx.mem_len).unwrap_or_else(|_| unreachable!()),
            MEMORY_ALIGN,
        )
        .unwrap_or_else(|_| unreachable!());
        // SAFETY: `mem_base` was allocated with `memory_allocator` and `mem_layout`.
        unsafe { self.memory_allocator.deallocate(vmctx.mem_base, mem_layout) };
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
    /// Construct found in unreachable code. Only used for keeping track of nesting.
    Dead,
}

/// Translates the body of a single Wasm function into Cranelift IR.
struct Translator<'a> {
    builder: FunctionBuilder<'a>,
    types: &'a [FuncSig],
    /// Identifier of the signature of each entry of `types`. See [`TableEntry::type_id`].
    type_ids: &'a [u64],
    funcs: &'a [FuncSig],
    /// Number of imported functions, which are the first entries of `funcs`.
    num_imports: usize,
    globals: &'a [Value],
    func_idx: usize,
    vmctx: ir::Value,
    locals: Vec<Variable>,
    stack: Vec<ir::Value>,
    frames: Vec<Frame>,
    reachable: bool,
    func_refs: BTreeMap<u32, ir::FuncRef>,
    /// Reference to [`stack_switch::stack_switch_yield`].
    yield_ref: ir::FuncRef,
}

impl<'a> Translator<'a> {
    fn new(
        mut builder: FunctionBuilder<'a>,
        types: &'a [FuncSig],
        type_ids: &'a [u64],
        funcs: &'a [FuncSig],
        num_imports: usize,
        globals: &'a [Value],
        func_idx: usize,
    ) -> Self {
        let entry = builder.create_block();
        builder.append_block_params_for_function_params(entry);
        builder.switch_to_block(entry);
        let vmctx = builder.block_params(entry)[0];

        let mut yield_sig = Signature::new(CallConv::SystemV);
        yield_sig.params.push(AbiParam::new(types::I64));

        let signature = builder.import_signature(yield_sig);
        let name = builder
            .func
            .declare_imported_user_function(UserExternalName::new(NAMESPACE_HOST, 0));
        let yield_ref = builder.import_function(ExtFuncData {
            name: ExternalName::user(name),
            signature,
            colocated: false,
            patchable: false,
        });

        Translator {
            builder,
            types,
            type_ids,
            funcs,
            num_imports,
            globals,
            func_idx,
            vmctx,
            locals: Vec::new(),
            stack: Vec::new(),
            frames: Vec::new(),
            reachable: true,
            func_refs: BTreeMap::new(),
            yield_ref,
        }
    }

    fn translate(&mut self, body: &wasmparser::FunctionBody) -> Result<(), Error> {
        let funcs = self.funcs;
        let sig = &funcs[self.func_idx];
        let entry = self.builder.current_block().unwrap();

        // Parameters.
        for (i, ty) in sig.params.iter().enumerate() {
            let var = self.builder.declare_var(*ty);
            let val = self.builder.block_params(entry)[i + 1];
            self.builder.def_var(var, val);
            self.locals.push(var);
        }

        // Declared locals, initialized to zero.
        for local in body.get_locals_reader()? {
            let (count, ty) = local?;
            let ty = val_type(ty)?;
            for _ in 0..count {
                let var = self.builder.declare_var(ty);
                let zero = self.builder.ins().iconst(ty, 0);
                self.builder.def_var(var, zero);
                self.locals.push(var);
            }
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

        let mut reader = body.get_operators_reader()?;
        while !reader.eof() {
            let op = reader.read()?;
            self.translate_op(op)?;
        }

        // The final `end` has switched to the return block.
        if self.reachable {
            let rets = self.stack.split_off(self.stack.len() - results.len());
            self.builder.ins().return_(&rets);
        }

        self.builder.seal_all_blocks();
        Ok(())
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

    /// Pops a Wasm address, bounds-checks it, and returns the native address to access.
    fn mem_addr(&mut self, memarg: &wasmparser::MemArg, access_size: u64) -> ir::Value {
        let addr = self.stack.pop().unwrap_or_else(|| unreachable!());
        let addr = self.builder.ins().uextend(types::I64, addr);
        let mem_len = self.vmctx_load(offset_of!(VmCtx, mem_len));
        // Can't overflow, as `addr` and `memarg.offset` both fit in 32 bits.
        let end = self
            .builder
            .ins()
            .iadd_imm_u(addr, (memarg.offset + access_size) as i64);
        let oob = self
            .builder
            .ins()
            .icmp(IntCC::UnsignedGreaterThan, end, mem_len);
        self.builder.ins().trapnz(oob, TrapCode::HEAP_OUT_OF_BOUNDS);
        let base = self.vmctx_load(offset_of!(VmCtx, mem_base));
        let ptr = self.builder.ins().iadd(base, addr);
        self.builder.ins().iadd_imm_u(ptr, memarg.offset as i64)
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
                Operator::Block { .. } | Operator::Loop { .. } | Operator::If { .. } => {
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
                self.builder.ins().trap(TrapCode::user(1).unwrap());
                self.reachable = false;
            }

            Operator::Block { blockty } => {
                let (params, results) = self.block_type(blockty)?;
                let dest = self.create_block_with_params(&results);
                self.frames.push(Frame {
                    kind: FrameKind::Block,
                    dest,
                    dest_reached: false,
                    num_params: params.len(),
                    num_results: results.len(),
                    height: self.stack.len() - params.len(),
                });
            }
            Operator::Loop { blockty } => {
                let (params, results) = self.block_type(blockty)?;
                let header = self.create_block_with_params(&params);
                let dest = self.create_block_with_params(&results);
                let args = self.top_n(params.len());
                self.builder.ins().jump(header, &args);
                let height = self.stack.len() - params.len();
                self.stack.truncate(height);
                self.builder.switch_to_block(header);
                self.stack
                    .extend_from_slice(self.builder.block_params(header));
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
                self.builder
                    .ins()
                    .brif(cond, then_block, &[], else_block, &[]);
                self.builder.switch_to_block(then_block);
                let height = self.stack.len() - params.len();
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
                self.stack.extend_from_slice(&params);
                self.builder.switch_to_block(else_block);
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
                self.builder.switch_to_block(frame.dest);
                self.stack
                    .extend_from_slice(self.builder.block_params(frame.dest));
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
                let rets = self.stack[self.stack.len() - n..].to_vec();
                self.builder.ins().return_(&rets);
                self.reachable = false;
            }
            Operator::Call { function_index } if (function_index as usize) < self.num_imports => {
                // Calling an import consists in writing its parameters to the values buffer and
                // its index to `import_idx`, then switching back to the host with
                // `stack_switch_yield`. The host writes the result to the values buffer before
                // resuming the execution.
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
                let stack_ctx = self.vmctx_load(offset_of!(VmCtx, stack_ctx));
                self.builder.ins().call(self.yield_ref, &[stack_ctx]);

                if let Some(ty) = result_ty {
                    let values = self.vmctx_load(offset_of!(VmCtx, values));
                    let raw_result =
                        self.builder
                            .ins()
                            .load(i64t, MemFlagsData::trusted(), values, 0);
                    if ty == i64t {
                        self.stack.push(raw_result);
                    } else {
                        let result = self.builder.ins().ireduce(ty, raw_result);
                        self.stack.push(result);
                    }
                }
            }
            Operator::Call { function_index } => {
                let funcs = self.funcs;
                let sig = &funcs[function_index as usize];
                let (num_params, num_results) = (sig.params.len(), sig.results.len());
                let func_ref = match self.func_refs.get(&function_index) {
                    Some(r) => *r,
                    None => {
                        let r = import_wasm_func(&mut self.builder, sig, function_index);
                        self.func_refs.insert(function_index, r);
                        r
                    }
                };
                let mut args = vec![self.vmctx];
                args.extend(self.stack.drain(self.stack.len() - num_params..));
                let call = self.builder.ins().call(func_ref, &args);
                let results = self.builder.inst_results(call);
                debug_assert_eq!(results.len(), num_results);
                self.stack.extend_from_slice(results);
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
                self.builder
                    .ins()
                    .trapnz(oob, TrapCode::user(2).unwrap_or_else(|| unreachable!()));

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
                self.builder
                    .ins()
                    .trapz(callee, TrapCode::user(3).unwrap_or_else(|| unreachable!()));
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
                self.builder
                    .ins()
                    .trapnz(bad_sig, TrapCode::user(4).unwrap_or_else(|| unreachable!()));

                let sig_ref = self.builder.import_signature(sig.to_clif());
                let mut args = vec![self.vmctx];
                args.extend(self.stack.drain(self.stack.len() - sig.params.len()..));
                let call = self.builder.ins().call_indirect(sig_ref, callee, &args);
                let results = self.builder.inst_results(call);
                debug_assert_eq!(results.len(), sig.results.len());
                self.stack.extend_from_slice(results);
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
                let v = self.builder.use_var(self.locals[local_index as usize]);
                self.stack.push(v);
            }
            Operator::LocalSet { local_index } => {
                let v = self.stack.pop().unwrap_or_else(|| unreachable!());
                self.builder.def_var(self.locals[local_index as usize], v);
            }
            Operator::LocalTee { local_index } => {
                let v = *self.stack.last().unwrap();
                self.builder.def_var(self.locals[local_index as usize], v);
            }
            Operator::GlobalGet { global_index } => {
                let ty = match self.globals[global_index as usize] {
                    Value::I32(_) => i32t,
                    Value::I64(_) => i64t,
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
                let len = self.vmctx_load(offset_of!(VmCtx, mem_len));
                let pages = self.builder.ins().ushr_imm_u(len, 16);
                let v = self.builder.ins().ireduce(i32t, pages);
                self.stack.push(v);
            }
            Operator::MemoryGrow { .. } => {
                // Similar to calling an import: writes the zero-extended delta to the first slot
                // of the values buffer and `IMPORT_IDX_MEMORY_GROW` to `import_idx`, then
                // switches back to the host with `stack_switch_yield`. The host might grow the memory
                // and writes the result to the values buffer before resuming the execution. The
                // memory might move, but `mem_base` and `mem_len` are loaded again from the
                // `VmCtx` at each access.
                let delta = self.stack.pop().unwrap_or_else(|| unreachable!());
                let delta = self.builder.ins().uextend(i64t, delta);
                // The values buffer always has at least one slot.
                let values = self.vmctx_load(offset_of!(VmCtx, values));
                self.builder
                    .ins()
                    .store(MemFlagsData::trusted(), delta, values, 0);
                let import_idx = self
                    .builder
                    .ins()
                    .iconst(i32t, i64::from(IMPORT_IDX_MEMORY_GROW));
                self.builder.ins().store(
                    MemFlagsData::trusted(),
                    import_idx,
                    self.vmctx,
                    offset_of!(VmCtx, import_idx) as i32,
                );
                let stack_ctx = self.vmctx_load(offset_of!(VmCtx, stack_ctx));
                self.builder.ins().call(self.yield_ref, &[stack_ctx]);

                let values = self.vmctx_load(offset_of!(VmCtx, values));
                let raw_result = self
                    .builder
                    .ins()
                    .load(i64t, MemFlagsData::trusted(), values, 0);
                let v = self.builder.ins().ireduce(i32t, raw_result);
                self.stack.push(v);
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
            // Cranelift's division and remainder trap on division by zero and on overflow,
            // and `srem(INT_MIN, -1)` returns 0, which matches Wasm semantics.
            Operator::I32DivS | Operator::I64DivS => {
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().sdiv(a, b);
                self.stack.push(v);
            }
            Operator::I32DivU | Operator::I64DivU => {
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().udiv(a, b);
                self.stack.push(v);
            }
            Operator::I32RemS | Operator::I64RemS => {
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
                let v = self.builder.ins().srem(a, b);
                self.stack.push(v);
            }
            Operator::I32RemU | Operator::I64RemU => {
                let b = self.stack.pop().unwrap_or_else(|| unreachable!());
                let a = self.stack.pop().unwrap_or_else(|| unreachable!());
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

            _ => return Err(Error::Unsupported("operator")),
        }

        Ok(())
    }
}
