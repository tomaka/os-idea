// Copyright 2026  Pierre Krieger

//! Rewrites a Wasm program that uses WASI so that it uses Redshirt interfaces instead.
//!
//! See [`rewrite`].
//!
//! # Supported WASI versions
//!
//! - WASI preview 0, whose functions are imported from the Wasm module named `wasi_unstable`.
//! - WASI preview 1, whose functions are imported from the Wasm module named
//!   `wasi_snapshot_preview1`.
//! - Core Wasm modules that import functions from Wasm modules whose name starts with `wasi:`,
//!   which is how the core modules found within WASI preview 2 and later components import
//!   their functions.
//!
//! WASI preview 2 and later are normally distributed as components rather than core Wasm
//! modules. Components aren't supported, as converting a component into a core Wasm module
//! requires implementing the canonical ABI of the component model. [`rewrite`] returns
//! [`Error::Component`] if it is passed a component.
//!
//! # How the rewriting works
//!
//! Every function imported from WASI is removed from the imports of the module and replaced
//! with a function defined within the module and with the same signature. The function
//! indices of the rewritten module are as follows:
//!
//! - The functions imported by the original module that aren't WASI functions, in the same
//!   order as in the original module.
//! - The functions defined by the original module, in the same order as in the original
//!   module.
//! - The functions that replace the WASI functions, in the same order as their imports in the
//!   original module.
//!
//! All the references to a function (calls, exports, element segments, names in the `name`
//! custom section, etc.) are updated accordingly.
//!
//! At the moment, the body of every replacement function consists in an `unreachable`
//! instruction.
//!
//! Additionally, if the module exports a function named `_start`, which is what WASI programs
//! export as their entry point, and doesn't export anything named `main`, then the function
//! named `_start` is also exported under the name `main`, which is the entry point of
//! Redshirt programs.
//!
//! Custom sections other than `name`, `producers`, and `target_features` are removed, as
//! they might refer to function indices or code offsets that are no longer valid (for
//! example DWARF debug information).

#![no_std]

extern crate alloc;

use alloc::{borrow::ToOwned as _, string::String, vec::Vec};
use core::{convert::Infallible, fmt};
use wasm_encoder::reencode::{self, Reencode};

/// Rewrites the given Wasm module that uses WASI so that it uses Redshirt interfaces instead.
///
/// See the documentation of the crate for details.
pub fn rewrite(wasm: &[u8]) -> Result<Vec<u8>, Error> {
    // Check whether the input is a component before validating it, in order to return a
    // more precise error.
    if let Some(Ok(wasmparser::Payload::Version {
        encoding: wasmparser::Encoding::Component,
        ..
    })) = wasmparser::Parser::new(0).parse_all(wasm).next()
    {
        return Err(Error::Component);
    }

    wasmparser::Validator::new()
        .validate_all(wasm)
        .map_err(Error::InvalidWasm)?;

    // Gather the information required to perform the rewriting.
    let mut wasi_imports = Vec::new();
    // For each function imported by the original module, whether it is a WASI function.
    let mut function_imports_are_wasi = Vec::new();
    let mut num_defined_functions = 0u32;
    let mut start_export = None;
    let mut has_main_export = false;
    for payload in wasmparser::Parser::new(0).parse_all(wasm) {
        match payload.map_err(Error::InvalidWasm)? {
            wasmparser::Payload::ImportSection(section) => {
                for import in section.into_imports() {
                    let import = import.map_err(Error::InvalidWasm)?;
                    let is_wasi = import.module == "wasi_snapshot_preview1"
                        || import.module == "wasi_unstable"
                        || import.module.starts_with("wasi:");
                    match (import.ty, is_wasi) {
                        (
                            wasmparser::TypeRef::Func(type_index)
                            | wasmparser::TypeRef::FuncExact(type_index),
                            true,
                        ) => {
                            function_imports_are_wasi.push(true);
                            wasi_imports.push(WasiImport {
                                module: import.module,
                                name: import.name,
                                type_index,
                            });
                        }
                        (
                            wasmparser::TypeRef::Func(_) | wasmparser::TypeRef::FuncExact(_),
                            false,
                        ) => function_imports_are_wasi.push(false),
                        (_, true) => {
                            return Err(Error::NonFunctionWasiImport {
                                module: import.module.to_owned(),
                                name: import.name.to_owned(),
                            });
                        }
                        (_, false) => {}
                    }
                }
            }
            wasmparser::Payload::FunctionSection(section) => {
                num_defined_functions = section.count();
            }
            wasmparser::Payload::ExportSection(section) => {
                for export in section {
                    let export = export.map_err(Error::InvalidWasm)?;
                    match (export.name, export.kind) {
                        ("_start", wasmparser::ExternalKind::Func) => {
                            start_export = Some(export.index);
                        }
                        ("main", _) => has_main_export = true,
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    // The validator guarantees that the number of functions is way below `u32::MAX`, so
    // none of the additions below can overflow.
    let num_kept_imports = u32::try_from(
        function_imports_are_wasi
            .iter()
            .filter(|is_wasi| !**is_wasi)
            .count(),
    )
    .unwrap_or_else(|_| unreachable!());
    let mut function_indices = Vec::with_capacity(
        function_imports_are_wasi.len()
            + usize::try_from(num_defined_functions).unwrap_or_else(|_| unreachable!()),
    );
    let mut next_kept_import = 0;
    let mut next_replacement = num_kept_imports + num_defined_functions;
    for is_wasi in function_imports_are_wasi {
        if is_wasi {
            function_indices.push(next_replacement);
            next_replacement += 1;
        } else {
            function_indices.push(next_kept_import);
            next_kept_import += 1;
        }
    }
    function_indices.extend((0..num_defined_functions).map(|index| num_kept_imports + index));

    let mut rewriter = Rewriter {
        wasi_imports,
        function_indices,
        main_export: start_export.filter(|_| !has_main_export),
        function_section_emitted: false,
        code_section_emitted: false,
    };

    let mut module = wasm_encoder::Module::new();
    rewriter
        .parse_core_module(&mut module, wasmparser::Parser::new(0), wasm)
        .map_err(Error::Reencode)?;
    Ok(module.finish())
}

/// Error that can happen during [`rewrite`].
#[derive(Debug)]
pub enum Error {
    /// The input isn't a valid Wasm module.
    InvalidWasm(wasmparser::BinaryReaderError),
    /// The input is a Wasm component rather than a core Wasm module. Components, which is
    /// notably how WASI preview 2 programs are distributed, aren't supported.
    Component,
    /// The module imports something that isn't a function from a WASI module.
    NonFunctionWasiImport {
        /// Wasm module name of the offending import.
        module: String,
        /// Name of the offending import.
        name: String,
    },
    /// Failed to re-encode the module.
    Reencode(reencode::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidWasm(err) => write!(f, "invalid Wasm module: {err}"),
            Error::Component => write!(f, "Wasm components aren't supported"),
            Error::NonFunctionWasiImport { module, name } => {
                write!(f, "WASI import isn't a function: {module:?}.{name:?}")
            }
            Error::Reencode(err) => write!(f, "failed to re-encode the Wasm module: {err}"),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Error::InvalidWasm(err) => Some(err),
            Error::Component | Error::NonFunctionWasiImport { .. } => None,
            Error::Reencode(err) => Some(err),
        }
    }
}

/// Function imported from WASI by the original module.
struct WasiImport<'a> {
    /// Wasm module name of the import, such as `wasi_snapshot_preview1`.
    module: &'a str,
    /// Name of the import, such as `fd_write`.
    name: &'a str,
    /// Index of the type of the function, which is the same in the original and the
    /// rewritten modules.
    type_index: u32,
}

/// Implementation of [`Reencode`] that performs the rewriting.
struct Rewriter<'a> {
    /// List of all the WASI functions imported by the original module, in the order of the
    /// imports.
    wasi_imports: Vec<WasiImport<'a>>,
    /// For each function index of the original module, the corresponding function index in
    /// the rewritten module.
    function_indices: Vec<u32>,
    /// If `Some`, a function export named `main` must be added for the function with this
    /// index in the original module.
    main_export: Option<u32>,
    /// `true` if the function section of the rewritten module has been written.
    function_section_emitted: bool,
    /// `true` if the code section of the rewritten module has been written.
    code_section_emitted: bool,
}

impl Rewriter<'_> {
    /// Adds to the given section the body of each function that replaces a WASI function.
    fn push_replacement_functions_bodies(&self, code: &mut wasm_encoder::CodeSection) {
        for import in &self.wasi_imports {
            let mut function = wasm_encoder::Function::new([]);

            // Each WASI function is matched here, in order to make it possible to give it a
            // real implementation. A real implementation can use the parameters of the
            // function as locals `0..n`, where `n` is the number of parameters of
            // `import.type_index`, must leave the results of the function on the stack, and
            // doesn't need to add the final `end` instruction.
            match (import.module, import.name) {
                (
                    "wasi_snapshot_preview1" | "wasi_unstable",
                    "clock_res_get" | "clock_time_get" | "poll_oneoff" | "sched_yield",
                ) => {
                    // TODO: implement using the Redshirt timer interface
                    function.instructions().unreachable();
                }
                (module, _) if module.starts_with("wasi:clocks/") => {
                    // TODO: implement using the Redshirt timer interface
                    function.instructions().unreachable();
                }
                _ => {
                    // TODO: implement using the appropriate Redshirt interfaces
                    function.instructions().unreachable();
                }
            }

            function.instructions().end();
            code.function(&function);
        }
    }
}

impl Reencode for Rewriter<'_> {
    type Error = Infallible;

    fn function_index(&mut self, func: u32) -> Result<u32, reencode::Error> {
        // The module has been validated, so all the function indices are in range.
        Ok(usize::try_from(func)
            .ok()
            .and_then(|func| self.function_indices.get(func))
            .copied()
            .unwrap_or_else(|| unreachable!()))
    }

    fn parse_import_section(
        &mut self,
        imports: &mut wasm_encoder::ImportSection,
        section: wasmparser::ImportSectionReader<'_>,
    ) -> Result<(), reencode::Error> {
        for import in section.into_imports() {
            let import = import?;
            // Non-function WASI imports have been rejected before the rewriting.
            if self
                .wasi_imports
                .iter()
                .any(|wasi| wasi.module == import.module && wasi.name == import.name)
            {
                continue;
            }
            self.parse_import(imports, import)?;
        }
        Ok(())
    }

    fn parse_function_section(
        &mut self,
        functions: &mut wasm_encoder::FunctionSection,
        section: wasmparser::FunctionSectionReader<'_>,
    ) -> Result<(), reencode::Error> {
        reencode::utils::parse_function_section(self, functions, section)?;
        for import in &self.wasi_imports {
            functions.function(import.type_index);
        }
        self.function_section_emitted = true;
        Ok(())
    }

    fn parse_code_section(
        &mut self,
        code: &mut wasm_encoder::CodeSection,
        section: wasmparser::CodeSectionReader<'_>,
    ) -> Result<(), reencode::Error> {
        reencode::utils::parse_code_section(self, code, section)?;
        self.push_replacement_functions_bodies(code);
        self.code_section_emitted = true;
        Ok(())
    }

    fn parse_export_section(
        &mut self,
        exports: &mut wasm_encoder::ExportSection,
        section: wasmparser::ExportSectionReader<'_>,
    ) -> Result<(), reencode::Error> {
        reencode::utils::parse_export_section(self, exports, section)?;
        if let Some(main_export) = self.main_export {
            let index = self.function_index(main_export)?;
            exports.export("main", wasm_encoder::ExportKind::Func, index);
        }
        Ok(())
    }

    fn parse_custom_section(
        &mut self,
        module: &mut wasm_encoder::Module,
        section: wasmparser::CustomSectionReader<'_>,
    ) -> Result<(), reencode::Error> {
        match section.name() {
            "name" | "producers" | "target_features" => {
                reencode::utils::parse_custom_section(self, module, section)
            }
            _ => Ok(()),
        }
    }

    fn intersperse_section_hook(
        &mut self,
        module: &mut wasm_encoder::Module,
        _after: Option<wasm_encoder::SectionId>,
        before: Option<wasm_encoder::SectionId>,
    ) -> Result<(), reencode::Error> {
        // If the original module doesn't have any function or code section, they must be
        // added in order to hold the replacement functions.
        if self.wasi_imports.is_empty() {
            return Ok(());
        }

        if !self.function_section_emitted
            && !matches!(
                before,
                Some(
                    wasm_encoder::SectionId::Type
                        | wasm_encoder::SectionId::Import
                        | wasm_encoder::SectionId::Function
                )
            )
        {
            let mut functions = wasm_encoder::FunctionSection::new();
            for import in &self.wasi_imports {
                functions.function(import.type_index);
            }
            module.section(&functions);
            self.function_section_emitted = true;
        }

        if !self.code_section_emitted
            && matches!(before, None | Some(wasm_encoder::SectionId::Data))
        {
            let mut code = wasm_encoder::CodeSection::new();
            self.push_replacement_functions_bodies(&mut code);
            module.section(&code);
            self.code_section_emitted = true;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests;
