// Copyright 2026  Pierre Krieger

//! Adds the virtual filesystem to a program.
//!
//! The virtual filesystem is the `wasi-filesystem` crate, compiled for Wasm by the build script. Its
//! functions, globals, and table are added to the ones of the program.
//!
//! The virtual filesystem expects to have its own memory, but Redshirt only supports programs that
//! have one memory. This separate memory is consequently emulated: it is a region of the memory of
//! the program, and all the instructions of the virtual filesystem that access the memory are
//! modified in order to add the address of the start of this region. This makes it possible to move
//! the region, which is necessary in order to make it larger if the program has itself allocated the
//! memory that follows.
// TODO: use an actual separate memory once the executor supports programs with multiple memories

use crate::write_bytes;
use alloc::{string::String, vec::Vec};
use core::convert::Infallible;
use wasm_encoder::reencode::Reencode;

/// The `wasi-filesystem` crate compiled for Wasm.
const WASM: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/wasi_filesystem.wasm"));

/// Virtual filesystem, before being added to a program.
pub struct Filesystem {
    types: Vec<wasmparser::FuncType>,
    /// Wasm module name, name, and type index.
    imports: Vec<(&'static str, &'static str, u32)>,
    /// Type index of every function, starting with the imports.
    functions: Vec<u32>,
    globals: Vec<wasmparser::Global<'static>>,
    /// Number of elements of the table.
    table_size: u64,
    elements: Vec<wasmparser::Element<'static>>,
    /// Function exports.
    exports: Vec<(&'static str, u32)>,
    bodies: Vec<wasmparser::FunctionBody<'static>>,
    /// Address and content of each data segment.
    data: Vec<(u32, &'static [u8])>,
    /// Initial size of the memory, in pages.
    memory_size: u32,
}

/// Indices to use for the first item that is added to the program.
pub struct Layout {
    pub first_type: u32,
    pub first_import: u32,
    pub first_function: u32,
    pub first_global: u32,
    pub table: u32,
}

/// Items to add to the program. See [`Filesystem::generate`].
pub struct Generated {
    pub types: Vec<wasm_encoder::FuncType>,
    /// Functions to import, as Wasm module name, name, and type index.
    pub imports: Vec<(String, &'static str, u32)>,
    /// Type index and body of each function. Their number is [`Filesystem::num_added_functions`].
    pub functions: Vec<(u32, wasm_encoder::Function)>,
    pub globals: Vec<(wasm_encoder::GlobalType, wasm_encoder::ConstExpr)>,
    /// Number of elements of the table.
    pub table_size: u64,
    /// Offset in the table, and indices of functions.
    pub elements: Vec<(wasm_encoder::ConstExpr, Vec<u32>)>,
}

impl Filesystem {
    /// Loads the virtual filesystem.
    pub fn new() -> Self {
        let mut filesystem = Filesystem {
            types: Vec::new(),
            imports: Vec::new(),
            functions: Vec::new(),
            globals: Vec::new(),
            table_size: 0,
            elements: Vec::new(),
            exports: Vec::new(),
            bodies: Vec::new(),
            data: Vec::new(),
            memory_size: 0,
        };

        for payload in wasmparser::Parser::new(0).parse_all(WASM) {
            match valid(payload) {
                wasmparser::Payload::TypeSection(section) => {
                    for rec_group in section {
                        for sub_type in valid(rec_group).into_types() {
                            let wasmparser::CompositeInnerType::Func(func_type) =
                                sub_type.composite_type.inner
                            else {
                                unreachable!()
                            };
                            filesystem.types.push(func_type);
                        }
                    }
                }
                wasmparser::Payload::ImportSection(section) => {
                    for import in section.into_imports() {
                        let import = valid(import);
                        let wasmparser::TypeRef::Func(type_index) = import.ty else {
                            unreachable!()
                        };
                        filesystem
                            .imports
                            .push((import.module, import.name, type_index));
                        filesystem.functions.push(type_index);
                    }
                }
                wasmparser::Payload::FunctionSection(section) => {
                    filesystem.functions.extend(section.into_iter().map(valid));
                }
                wasmparser::Payload::TableSection(section) => {
                    for table in section {
                        filesystem.table_size = valid(table).ty.initial;
                    }
                }
                wasmparser::Payload::MemorySection(section) => {
                    for memory in section {
                        filesystem.memory_size =
                            u32::try_from(valid(memory).initial).unwrap_or_else(|_| unreachable!());
                    }
                }
                wasmparser::Payload::GlobalSection(section) => {
                    filesystem.globals.extend(section.into_iter().map(valid));
                }
                wasmparser::Payload::ExportSection(section) => {
                    for export in section.into_iter().map(valid) {
                        if matches!(export.kind, wasmparser::ExternalKind::Func) {
                            filesystem.exports.push((export.name, export.index));
                        }
                    }
                }
                wasmparser::Payload::ElementSection(section) => {
                    filesystem.elements.extend(section.into_iter().map(valid));
                }
                wasmparser::Payload::CodeSectionEntry(body) => filesystem.bodies.push(body),
                wasmparser::Payload::DataSection(section) => {
                    for segment in section.into_iter().map(valid) {
                        let wasmparser::DataKind::Active { offset_expr, .. } = segment.kind else {
                            unreachable!()
                        };
                        let wasmparser::Operator::I32Const { value } =
                            valid(offset_expr.get_operators_reader().read())
                        else {
                            unreachable!()
                        };
                        filesystem.data.push((value.cast_unsigned(), segment.data));
                    }
                }
                _ => {}
            }
        }
        filesystem
    }

    /// Returns the index of the function that implements the given function of WASI preview 0 (if
    /// `unstable` is `true`) or 1, or `None` if it isn't implemented by the virtual filesystem or if
    /// its signature is different.
    ///
    /// The index is relative to [`Layout::first_function`].
    pub fn wasi_function(
        &self,
        name: &str,
        unstable: bool,
        signature: &wasmparser::FuncType,
    ) -> Option<u32> {
        if !name.starts_with("fd_") && !name.starts_with("path_") {
            return None;
        }
        // Some functions of WASI preview 0 have a different implementation, whose name has a suffix.
        self.exports
            .iter()
            .find(|(export, _)| unstable && export.strip_suffix("_unstable") == Some(name))
            .or_else(|| self.exports.iter().find(|(export, _)| *export == name))
            .map(|(_, index)| *index)
            .filter(|index| {
                usize::try_from(*index)
                    .ok()
                    .and_then(|index| self.functions.get(index))
                    .and_then(|type_index| usize::try_from(*type_index).ok())
                    .and_then(|type_index| self.types.get(type_index))
                    .is_some_and(|ty| {
                        ty.params() == signature.params() && ty.results() == signature.results()
                    })
            })
    }

    /// Returns the index of the function named `name`, relative to [`Layout::first_function`].
    fn exported_function(&self, name: &str) -> u32 {
        self.exports
            .iter()
            .find(|(export, _)| *export == name)
            .map(|(_, index)| *index)
            .unwrap_or_else(|| unreachable!())
    }

    /// Returns the index of the function that takes as parameter a file descriptor and returns the
    /// error to report when waiting for it to be ready, relative to [`Layout::first_function`].
    #[inline]
    pub fn poll_function(&self) -> u32 {
        self.exported_function("poll_descriptor")
    }

    /// Returns the index of the function that must be called before any other one, relative to
    /// [`Layout::first_function`]. It has no parameter and no result, and can be called multiple
    /// times.
    pub fn prepare_function(&self) -> u32 {
        // Added after all the other ones.
        self.num_added_functions() - 1
    }

    /// Number of functions that are imported by the program in order to use Redshirt interfaces.
    pub fn num_added_imports(&self) -> u32 {
        u32::try_from(
            self.imports
                .iter()
                .filter(|(module, ..)| *module != "program")
                .count(),
        )
        .unwrap_or_else(|_| unreachable!())
    }

    /// Number of functions that are added to the program, without the imports.
    pub fn num_added_functions(&self) -> u32 {
        // In addition to the functions of the virtual filesystem, there is one that makes the memory
        // larger, and `prepare_function`.
        u32::try_from(self.functions.len()).unwrap_or_else(|_| unreachable!()) + 2
    }

    /// Generates what must be added to the program.
    pub fn generate(&self, layout: &Layout) -> Generated {
        // Three globals precede the ones of the virtual filesystem: the address of the memory region,
        // which is -1 until the region is allocated, the number of pages that the virtual filesystem
        // believes to have, and the number of pages of the region. All the pages of the region beyond
        // the ones that the virtual filesystem knows of are filled with zeros.
        let base_global = layout.first_global;
        let size_global = layout.first_global + 1;
        let capacity_global = layout.first_global + 2;
        let mut_i32 = wasm_encoder::GlobalType {
            val_type: wasm_encoder::ValType::I32,
            mutable: true,
            shared: false,
        };
        let num_functions = u32::try_from(self.functions.len()).unwrap_or_else(|_| unreachable!());

        let mut rewriter = Rewriter {
            first_type: layout.first_type,
            first_function: layout.first_function,
            first_global: layout.first_global + 3,
            table: layout.table,
        };

        let mut types = self
            .types
            .iter()
            .map(|ty| {
                rewriter
                    .func_type(ty.clone())
                    .unwrap_or_else(|_| unreachable!())
            })
            .collect::<Vec<_>>();
        let grow_type =
            layout.first_type + u32::try_from(types.len()).unwrap_or_else(|_| unreachable!());
        types.push(wasm_encoder::FuncType::new(
            [wasm_encoder::ValType::I32],
            [wasm_encoder::ValType::I32],
        ));
        types.push(wasm_encoder::FuncType::new([], []));

        let mut imports = Vec::new();
        let mut functions = Vec::with_capacity(self.functions.len() + 2);

        // The imports of the virtual filesystem are replaced with functions that convert the
        // addresses. The index of all the functions relative to each other thus stays the same.
        for (module, name, type_index) in &self.imports {
            let mut function = wasm_encoder::Function::new([]);
            let mut instructions = function.instructions();
            match (*module, *name) {
                ("program", "read_memory") => {
                    instructions
                        .local_get(1)
                        .global_get(base_global)
                        .i32_add()
                        .local_get(0)
                        .local_get(2)
                        .memory_copy(0, 0);
                }
                ("program", "write_memory") => {
                    instructions
                        .local_get(0)
                        .local_get(1)
                        .global_get(base_global)
                        .i32_add()
                        .local_get(2)
                        .memory_copy(0, 0);
                }
                (module, name) => {
                    // Index of the parameter that contains an address.
                    let address_parameter = match (module, name) {
                        (_, "request") | ("interface", "wait_for_response") => 1,
                        (_, "notification") => 0,
                        // The virtual filesystem doesn't use anything else.
                        _ => unreachable!(),
                    };
                    let num_params = usize::try_from(*type_index)
                        .ok()
                        .and_then(|type_index| self.types.get(type_index))
                        .map(|ty| ty.params().len())
                        .and_then(|len| u32::try_from(len).ok())
                        .unwrap_or_else(|| unreachable!());
                    for parameter in 0..num_params {
                        instructions.local_get(parameter);
                        if parameter == address_parameter {
                            instructions.global_get(base_global).i32_add();
                        }
                    }
                    instructions.call(
                        layout.first_import
                            + u32::try_from(imports.len()).unwrap_or_else(|_| unreachable!()),
                    );
                    imports.push((String::from(module), name, layout.first_type + type_index));
                }
            }
            instructions.end();
            functions.push((layout.first_type + type_index, function));
        }

        // The functions of the virtual filesystem are modified in order to access the memory region.
        let grow_function = layout.first_function + num_functions;
        for (type_index, body) in self.functions[self.imports.len()..]
            .iter()
            .zip(&self.bodies)
        {
            let ty = usize::try_from(*type_index)
                .ok()
                .and_then(|type_index| self.types.get(type_index))
                .unwrap_or_else(|| unreachable!());

            // Three locals are added after the existing ones, in order to temporarily hold what is on the
            // stack after an address.
            let mut num_locals =
                u32::try_from(ty.params().len()).unwrap_or_else(|_| unreachable!());
            let mut locals = Vec::new();
            for local in valid(body.get_locals_reader()) {
                let (count, ty) = valid(local);
                num_locals += count;
                locals.push((
                    count,
                    rewriter.val_type(ty).unwrap_or_else(|_| unreachable!()),
                ));
            }
            let i32_local = num_locals;
            let second_i32_local = num_locals + 1;
            let i64_local = num_locals + 2;
            locals.push((2, wasm_encoder::ValType::I32));
            locals.push((1, wasm_encoder::ValType::I64));
            let mut function = wasm_encoder::Function::new(locals);

            for operator in valid(body.get_operators_reader()) {
                let operator = valid(operator);
                match &operator {
                    wasmparser::Operator::I32Load { .. }
                    | wasmparser::Operator::I32Load8S { .. }
                    | wasmparser::Operator::I32Load8U { .. }
                    | wasmparser::Operator::I32Load16S { .. }
                    | wasmparser::Operator::I32Load16U { .. }
                    | wasmparser::Operator::I64Load { .. }
                    | wasmparser::Operator::I64Load8S { .. }
                    | wasmparser::Operator::I64Load8U { .. }
                    | wasmparser::Operator::I64Load16S { .. }
                    | wasmparser::Operator::I64Load16U { .. }
                    | wasmparser::Operator::I64Load32S { .. }
                    | wasmparser::Operator::I64Load32U { .. } => {
                        function.instructions().global_get(base_global).i32_add();
                    }
                    wasmparser::Operator::I32Store { .. }
                    | wasmparser::Operator::I32Store8 { .. }
                    | wasmparser::Operator::I32Store16 { .. } => {
                        function
                            .instructions()
                            .local_set(i32_local)
                            .global_get(base_global)
                            .i32_add()
                            .local_get(i32_local);
                    }
                    wasmparser::Operator::I64Store { .. }
                    | wasmparser::Operator::I64Store8 { .. }
                    | wasmparser::Operator::I64Store16 { .. }
                    | wasmparser::Operator::I64Store32 { .. } => {
                        function
                            .instructions()
                            .local_set(i64_local)
                            .global_get(base_global)
                            .i32_add()
                            .local_get(i64_local);
                    }
                    wasmparser::Operator::MemoryCopy { .. } => {
                        function
                            .instructions()
                            .local_set(i32_local)
                            .global_get(base_global)
                            .i32_add()
                            .local_set(second_i32_local)
                            .global_get(base_global)
                            .i32_add()
                            .local_get(second_i32_local)
                            .local_get(i32_local);
                    }
                    wasmparser::Operator::MemoryFill { .. } => {
                        function
                            .instructions()
                            .local_set(i32_local)
                            .local_set(second_i32_local)
                            .global_get(base_global)
                            .i32_add()
                            .local_get(second_i32_local)
                            .local_get(i32_local);
                    }
                    wasmparser::Operator::MemorySize { .. } => {
                        function.instructions().global_get(size_global);
                        continue;
                    }
                    wasmparser::Operator::MemoryGrow { .. } => {
                        function.instructions().call(grow_function);
                        continue;
                    }
                    // The virtual filesystem doesn't use floating point numbers, SIMD, or atomics. Any other
                    // instruction that accesses the memory would access the one of the program.
                    wasmparser::Operator::F32Load { .. }
                    | wasmparser::Operator::F64Load { .. }
                    | wasmparser::Operator::F32Store { .. }
                    | wasmparser::Operator::F64Store { .. }
                    | wasmparser::Operator::MemoryInit { .. }
                    | wasmparser::Operator::V128Load { .. }
                    | wasmparser::Operator::V128Store { .. } => unreachable!(),
                    _ => {}
                }
                function.instruction(
                    &rewriter
                        .instruction(operator)
                        .unwrap_or_else(|_| unreachable!()),
                );
            }
            functions.push((layout.first_type + type_index, function));
        }

        // Equivalent of the `memory.grow` instruction for the virtual filesystem. Local 0 is the
        // number of pages to add, local 1 the new number of pages, local 2 the new capacity, and local
        // 3 the new address.
        let mut function = wasm_encoder::Function::new_with_locals_types([
            wasm_encoder::ValType::I32,
            wasm_encoder::ValType::I32,
            wasm_encoder::ValType::I32,
        ]);
        function
            .instructions()
            .local_get(0)
            .i32_const(65536)
            .i32_gt_u()
            .if_(wasm_encoder::BlockType::Empty)
            .i32_const(-1)
            .return_()
            .end()
            .global_get(size_global)
            .local_get(0)
            .i32_add()
            .local_tee(1)
            .global_get(capacity_global)
            .i32_gt_u()
            .if_(wasm_encoder::BlockType::Empty)
            // If nothing has been allocated after the region, it can be made larger in place.
            .global_get(base_global)
            .i32_const(16)
            .i32_shr_u()
            .global_get(capacity_global)
            .i32_add()
            .memory_size(0)
            .i32_eq()
            .if_(wasm_encoder::BlockType::Empty)
            .local_get(1)
            .global_get(capacity_global)
            .i32_sub()
            .memory_grow(0)
            .i32_const(-1)
            .i32_eq()
            .if_(wasm_encoder::BlockType::Empty)
            .i32_const(-1)
            .return_()
            .end()
            .local_get(1)
            .global_set(capacity_global)
            .else_()
            // Otherwise, the content is copied to a new region. The capacity is doubled, so that this
            // rarely happens, unless there isn't enough memory.
            // TODO: reuse the previous region for something
            .local_get(1)
            .global_get(size_global)
            .i32_add()
            .local_tee(2)
            .memory_grow(0)
            .local_tee(3)
            .i32_const(-1)
            .i32_eq()
            .if_(wasm_encoder::BlockType::Empty)
            .local_get(1)
            .local_tee(2)
            .memory_grow(0)
            .local_tee(3)
            .i32_const(-1)
            .i32_eq()
            .if_(wasm_encoder::BlockType::Empty)
            .i32_const(-1)
            .return_()
            .end()
            .end()
            .local_get(3)
            .i32_const(16)
            .i32_shl()
            .local_tee(3)
            .global_get(base_global)
            .global_get(size_global)
            .i32_const(16)
            .i32_shl()
            .memory_copy(0, 0)
            .local_get(3)
            .global_set(base_global)
            .local_get(2)
            .global_set(capacity_global)
            .end()
            .end()
            .global_get(size_global)
            .local_get(1)
            .global_set(size_global)
            .end();
        functions.push((grow_type, function));

        // `prepare_function`.
        // FIXME: same problem as the function that allocates the scratch buffer: the memory allocator
        // of the program must cope with the memory being grown by someone else
        let mut function =
            wasm_encoder::Function::new_with_locals_types([wasm_encoder::ValType::I32]);
        let mut instructions = function.instructions();
        let memory_size = self.memory_size.cast_signed();
        instructions
            .global_get(base_global)
            .i32_const(-1)
            .i32_ne()
            .if_(wasm_encoder::BlockType::Empty)
            .return_()
            .end()
            .i32_const(memory_size)
            .memory_grow(0)
            .local_tee(0)
            .i32_const(-1)
            .i32_eq()
            .if_(wasm_encoder::BlockType::Empty)
            .unreachable()
            .end()
            .local_get(0)
            .i32_const(16)
            .i32_shl()
            .local_tee(0)
            .global_set(base_global)
            .i32_const(memory_size)
            .global_set(size_global)
            .i32_const(memory_size)
            .global_set(capacity_global);
        // The executor doesn't support passive data segments.
        for (address, data) in &self.data {
            for (offset, chunk) in (u64::from(*address)..).step_by(8).zip(data.chunks(8)) {
                // The memory initially contains zeros.
                if chunk.iter().any(|byte| *byte != 0) {
                    write_bytes(&mut instructions, 0, offset, chunk);
                }
            }
        }
        instructions
            .call(layout.first_function + self.exported_function("initialize"))
            .end();
        functions.push((grow_type + 1, function));

        let mut globals = Vec::from([
            (mut_i32, wasm_encoder::ConstExpr::i32_const(-1)),
            (mut_i32, wasm_encoder::ConstExpr::i32_const(0)),
            (mut_i32, wasm_encoder::ConstExpr::i32_const(0)),
        ]);
        for global in &self.globals {
            globals.push((
                rewriter
                    .global_type(global.ty)
                    .unwrap_or_else(|_| unreachable!()),
                rewriter
                    .const_expr(global.init_expr.clone())
                    .unwrap_or_else(|_| unreachable!()),
            ));
        }

        let elements = self
            .elements
            .iter()
            .map(|element| {
                let (
                    wasmparser::ElementKind::Active { offset_expr, .. },
                    wasmparser::ElementItems::Functions(items),
                ) = (&element.kind, &element.items)
                else {
                    unreachable!()
                };
                (
                    rewriter
                        .const_expr(offset_expr.clone())
                        .unwrap_or_else(|_| unreachable!()),
                    items
                        .clone()
                        .into_iter()
                        .map(|index| layout.first_function + valid(index))
                        .collect::<Vec<_>>(),
                )
            })
            .collect::<Vec<_>>();

        Generated {
            types,
            imports,
            functions,
            globals,
            table_size: self.table_size,
            elements,
        }
    }
}

/// Converts the indices found in the virtual filesystem.
struct Rewriter {
    first_type: u32,
    first_function: u32,
    first_global: u32,
    table: u32,
}

impl Reencode for Rewriter {
    type Error = Infallible;

    fn type_index(&mut self, ty: u32) -> Result<u32, wasm_encoder::reencode::Error> {
        Ok(self.first_type + ty)
    }

    fn function_index(&mut self, func: u32) -> Result<u32, wasm_encoder::reencode::Error> {
        Ok(self.first_function + func)
    }

    fn global_index(&mut self, global: u32) -> Result<u32, wasm_encoder::reencode::Error> {
        Ok(self.first_global + global)
    }

    fn table_index(&mut self, _: u32) -> Result<u32, wasm_encoder::reencode::Error> {
        // The virtual filesystem only has one table.
        Ok(self.table)
    }
}

/// Extracts the outcome of parsing a part of [`WASM`].
fn valid<T>(outcome: wasmparser::Result<T>) -> T {
    // Has been generated by the compiler, and is always valid.
    outcome.unwrap_or_else(|err| panic!("invalid virtual filesystem: {err}"))
}
