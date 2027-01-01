// Copyright 2026  Pierre Krieger

//! Parses the documents that describe the programs to start when the kernel starts.
//!
//! See [`parse`].
//!
//! # Format
//!
//! The document is in the TOML format. It contains a table named `programs`, whose keys are
//! arbitrary names and whose values are the program instances to start:
//!
//! ```toml
//! [programs.network]
//! hash = "2221e37e2221e37e2221e37e2221e37e2221e37e2221e37e2221e37e2221e37e"
//!
//! [programs.network.interfaces]
//! 08669a0608669a0608669a0608669a0608669a0608669a0608669a0608669a06 = { type = "system" }
//!
//! [programs.browser]
//! hash = "545e635c545e635c545e635c545e635c545e635c545e635c545e635c545e635c"
//!
//! [programs.browser.interfaces]
//! 14d843c014d843c014d843c014d843c014d843c014d843c014d843c014d843c0 = { type = "program", name = "network" }
//! ```
//!
//! Each program has the following fields:
//!
//! - `hash`: Hash of the Wasm binary, as calculated by the `blob-hash` library.
//! - `interfaces`: Table containing, for each interface that the program uses, the program that
//!   handles it. The keys are the hashes of the interfaces. Can be omitted if the program doesn't
//!   use any interface.
//!
//! The handler of an interface is one of:
//!
//! - `{ type = "program", name = "..." }`: The program of the same document with the given name.
//! - `{ type = "system" }`: The program built in the system that implements the interface.
//!
//! In addition to `programs`, the document can contain a table named `machine-id-handler`, that
//! designates the program used in order to know the public key of the machine:
//!
//! ```toml
//! [machine-id-handler]
//! name = "identity"
//! after = ["storage"]
//! ```
//!
//! It has the following fields:
//!
//! - `name`: Name of a program of the document, which must handle the `machine-id-public` interface.
//! - `after`: List of names of programs of the document that must have been started before the program
//!   above is used, for example because it can't do anything without them. Can be omitted.
//!
//! These programs, and the ones that handle the interfaces that they use, must be on the boot disk. All
//! the other programs are only started once the public key is known, or once it is known that it can't be
//! obtained. If it can't be obtained or if the table is missing, the interfaces implemented by the system
//! consider all the machines as unknown.
//!
//! The document can also contain a table named `programs-fetch-handler`, that designates the program
//! used in order to obtain the programs that aren't on the boot disk:
//!
//! ```toml
//! [programs-fetch-handler]
//! name = "network"
//! after = ["network-configuration"]
//! ```
//!
//! It has the same fields as `machine-id-handler`, except that the program must handle the
//! `content-address-fetch` interface. These programs, and the ones that handle the interfaces that they
//! use, are started right after the ones of `machine-id-handler`, and must be on the boot disk.
//!
//! The document can also contain a table named `programs-compilation-cache`, that designates the
//! program where the outcome of the compilation of the programs is stored, so that starting the same
//! program again is faster:
//!
//! ```toml
//! [programs-compilation-cache]
//! name = "storage"
//! ```
//!
//! It has the same fields as `machine-id-handler`, except that the program must handle the `cache`
//! interface. These programs, and the ones that handle the interfaces that they use, are started right
//! after the ones of `programs-fetch-handler`. The programs that start before the cache is ready are
//! compiled without waiting for it.
//!
//! All the hashes are 64 lowercase hexadecimal digits. Unknown fields are forbidden.
//!
//! # Validity
//!
//! [`parse`] only checks the format of the document. The relationships between the programs are
//! checked by [`Document::validate`] and [`Document::programs_by_start_order`].

#![cfg_attr(not(test), no_std)]

extern crate alloc;

mod tests;

use alloc::{
    borrow::ToOwned as _,
    collections::{BTreeMap, BTreeSet},
    string::String,
    vec,
    vec::Vec,
};
use core::{fmt, ops::Range};

/// Successfully-parsed document. See [`parse`].
///
/// All the spans found within are ranges of bytes in the source of the document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    /// Programs to start, indexed by name.
    pub programs: BTreeMap<String, Program>,
    /// Program used in order to know the public key of the machine, if any.
    pub machine_id_handler: Option<DesignatedProgram>,
    /// Program used in order to obtain the programs that aren't on the boot disk, if any.
    pub programs_fetch_handler: Option<DesignatedProgram>,
    /// Program used in order to store the outcome of the compilation of the programs, if any.
    pub programs_compilation_cache: Option<DesignatedProgram>,
}

/// Program that the system itself uses. See [`Document::machine_id_handler`],
/// [`Document::programs_fetch_handler`], and [`Document::programs_compilation_cache`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesignatedProgram {
    /// Name of the program. Might not exist, see [`Document::validate`].
    pub name: String,
    /// Location of the value of [`DesignatedProgram::name`].
    pub name_span: Range<usize>,
    /// Names of the programs that must be started before this one is used, and their locations.
    /// They might not exist, see [`Document::validate`].
    pub after: Vec<(String, Range<usize>)>,
}

/// See [`Document::programs`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    /// Location of the name of the program.
    pub name_span: Range<usize>,
    /// Hash of the Wasm binary of the program, as calculated by the `blob-hash` library.
    pub hash: [u8; 32],
    /// Location of the value of [`Program::hash`].
    pub hash_span: Range<usize>,
    /// Interfaces that the program uses, indexed by interface hash.
    pub interfaces: BTreeMap<[u8; 32], Binding>,
}

/// See [`Program::interfaces`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    /// Location of the hash of the interface.
    pub interface_span: Range<usize>,
    /// Program that handles the interface.
    pub handler: Handler,
}

/// See [`Binding::handler`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Handler {
    /// The interface is handled by another program of the document.
    Program {
        /// Name of the program. Might not exist, see [`Document::validate`].
        name: String,
        /// Location of the value of `name`.
        name_span: Range<usize>,
    },
    /// The interface is handled by the program built in the system that implements it.
    System,
}

/// Parses a document. See the documentation of the crate for the format.
///
/// This doesn't check whether the document is valid. See [`Document::validate`].
pub fn parse(source: &str) -> Result<Document, Error> {
    let toml = toml_edit::Document::parse(source).map_err(|err| Error {
        span: err.span().unwrap_or(0..0),
        kind: ErrorKind::Syntax(err.message().to_owned()),
    })?;

    let mut programs = None;
    let mut machine_id_handler = None;
    let mut programs_fetch_handler = None;
    let mut programs_compilation_cache = None;
    for (field, item) in toml.iter() {
        let field_span = key_span(toml.as_table(), field);
        match field {
            "programs" => programs = Some(expect_table(item, field_span)?),
            "machine-id-handler" => {
                machine_id_handler = Some(parse_designated_program(item, field_span)?);
            }
            "programs-fetch-handler" => {
                programs_fetch_handler = Some(parse_designated_program(item, field_span)?);
            }
            "programs-compilation-cache" => {
                programs_compilation_cache = Some(parse_designated_program(item, field_span)?);
            }
            _ => {
                return Err(Error {
                    span: field_span,
                    kind: ErrorKind::UnknownField(field.to_owned()),
                });
            }
        }
    }
    let Some(programs_toml) = programs else {
        return Err(Error {
            span: 0..0,
            kind: ErrorKind::MissingField("programs"),
        });
    };

    let mut programs = BTreeMap::new();
    for (name, program) in programs_toml.iter() {
        let name_span = key_span(programs_toml, name);
        let program_toml = expect_table(program, name_span.clone())?;

        let mut hash = None;
        let mut interfaces = BTreeMap::new();
        for (field, item) in program_toml.iter() {
            let field_span = key_span(program_toml, field);
            match field {
                "hash" => {
                    let (value, span) = expect_string(item, field_span)?;
                    let Some(value) = parse_hash(value) else {
                        return Err(Error {
                            span,
                            kind: ErrorKind::InvalidHash,
                        });
                    };
                    hash = Some((value, span));
                }
                "interfaces" => {
                    let interfaces_toml = expect_table(item, field_span)?;
                    for (interface, handler) in interfaces_toml.iter() {
                        let interface_span = key_span(interfaces_toml, interface);
                        let Some(interface) = parse_hash(interface) else {
                            return Err(Error {
                                span: interface_span,
                                kind: ErrorKind::InvalidHash,
                            });
                        };

                        let handler_toml = expect_table(handler, interface_span.clone())?;
                        let mut ty = None;
                        let mut handler_name = None;
                        for (field, item) in handler_toml.iter() {
                            let field_span = key_span(handler_toml, field);
                            match field {
                                "type" => ty = Some(expect_string(item, field_span)?),
                                "name" => {
                                    let (value, span) = expect_string(item, field_span.clone())?;
                                    handler_name = Some((value, span, field_span));
                                }
                                _ => {
                                    return Err(Error {
                                        span: field_span,
                                        kind: ErrorKind::UnknownField(field.to_owned()),
                                    });
                                }
                            }
                        }

                        let handler = match (ty, handler_name) {
                            (Some(("program", _)), Some((name, name_span, _))) => {
                                Handler::Program {
                                    name: name.to_owned(),
                                    name_span,
                                }
                            }
                            (Some(("system", _)), None) => Handler::System,
                            (Some(("program", _)), None) => {
                                return Err(Error {
                                    span: interface_span,
                                    kind: ErrorKind::MissingField("name"),
                                });
                            }
                            (Some(("system", _)), Some((_, _, field_span))) => {
                                return Err(Error {
                                    span: field_span,
                                    kind: ErrorKind::UnknownField("name".to_owned()),
                                });
                            }
                            (Some((ty, span)), _) => {
                                return Err(Error {
                                    span,
                                    kind: ErrorKind::UnknownHandlerType(ty.to_owned()),
                                });
                            }
                            (None, _) => {
                                return Err(Error {
                                    span: interface_span,
                                    kind: ErrorKind::MissingField("type"),
                                });
                            }
                        };

                        // There can't be any duplicate, as TOML forbids duplicate keys and as
                        // each hash can only be written in one way.
                        interfaces.insert(
                            interface,
                            Binding {
                                interface_span,
                                handler,
                            },
                        );
                    }
                }
                _ => {
                    return Err(Error {
                        span: field_span,
                        kind: ErrorKind::UnknownField(field.to_owned()),
                    });
                }
            }
        }

        let Some((hash, hash_span)) = hash else {
            return Err(Error {
                span: name_span,
                kind: ErrorKind::MissingField("hash"),
            });
        };
        programs.insert(
            name.to_owned(),
            Program {
                name_span,
                hash,
                hash_span,
                interfaces,
            },
        );
    }

    Ok(Document {
        programs,
        machine_id_handler,
        programs_fetch_handler,
        programs_compilation_cache,
    })
}

/// Parses the value of `machine-id-handler`, `programs-fetch-handler`, or `programs-compilation-cache`.
/// `key_span` is the location of its key.
fn parse_designated_program(
    item: &toml_edit::Item,
    key_span: Range<usize>,
) -> Result<DesignatedProgram, Error> {
    let program_toml = expect_table(item, key_span.clone())?;
    let mut name = None;
    let mut after = Vec::new();
    for (field, item) in program_toml.iter() {
        let field_span = self::key_span(program_toml, field);
        match field {
            "name" => name = Some(expect_string(item, field_span)?),
            "after" => {
                let Some(array) = item.as_array() else {
                    return Err(Error {
                        span: item.span().unwrap_or(field_span),
                        kind: ErrorKind::WrongType {
                            expected: "array",
                            found: item.type_name(),
                        },
                    });
                };
                for value in array {
                    let span = value.span().unwrap_or_else(|| field_span.clone());
                    let Some(name) = value.as_str() else {
                        return Err(Error {
                            span,
                            kind: ErrorKind::WrongType {
                                expected: "string",
                                found: value.type_name(),
                            },
                        });
                    };
                    after.push((name.to_owned(), span));
                }
            }
            _ => {
                return Err(Error {
                    span: field_span,
                    kind: ErrorKind::UnknownField(field.to_owned()),
                });
            }
        }
    }
    let Some((name, name_span)) = name else {
        return Err(Error {
            span: key_span,
            kind: ErrorKind::MissingField("name"),
        });
    };
    Ok(DesignatedProgram {
        name: name.to_owned(),
        name_span,
        after,
    })
}

impl Document {
    /// Checks that all the programs referred to by a [`Handler::Program`], by
    /// [`Document::machine_id_handler`], by [`Document::programs_fetch_handler`], or by
    /// [`Document::programs_compilation_cache`] exist, and that no program directly or indirectly handles an interface that it uses itself.
    ///
    /// Doesn't check whether the system implements the interfaces bound to [`Handler::System`],
    /// as this isn't known by this crate.
    #[inline]
    pub fn validate(&self) -> Result<(), Error> {
        self.programs_by_start_order().map(|_| ())
    }

    /// Returns the name and description of all the programs, ordered in such a way that each
    /// program is found after all the programs that handle the interfaces that it uses.
    ///
    /// The programs of [`Document::machine_id_handler`], followed with the ones of
    /// [`Document::programs_fetch_handler`], followed with the ones of
    /// [`Document::programs_compilation_cache`], are found before all the other ones, except for the
    /// ones that handle the interfaces that they use.
    ///
    /// Returns an error in the same situations as [`Document::validate`].
    pub fn programs_by_start_order(&self) -> Result<Vec<(&str, &Program)>, Error> {
        let mut ordered = Vec::with_capacity(self.programs.len());
        // Names of the programs in `ordered`.
        let mut visited = BTreeSet::new();

        // Programs to start before the other ones.
        let mut first = Vec::new();
        for (name, name_span) in self
            .machine_id_handler
            .iter()
            .chain(&self.programs_fetch_handler)
            .chain(&self.programs_compilation_cache)
            .flat_map(|program| {
                core::iter::once((&program.name, &program.name_span))
                    .chain(program.after.iter().map(|(name, span)| (name, span)))
            })
        {
            let Some(program) = self.programs.get_key_value(name) else {
                return Err(Error {
                    span: name_span.clone(),
                    kind: ErrorKind::UnknownProgram(name.clone()),
                });
            };
            first.push(program);
        }

        // Depth-first search, where a program is added to `ordered` after all its handlers.
        for (name, program) in first.into_iter().chain(&self.programs) {
            if visited.contains(name.as_str()) {
                continue;
            }

            // Each program of the stack uses an interface handled by the next one. The iterator
            // yields the bindings that haven't been followed yet.
            let mut stack = vec![(name.as_str(), program, program.interfaces.values())];
            while let Some((name, program, bindings)) = stack.last_mut() {
                let Some(binding) = bindings.next() else {
                    visited.insert(*name);
                    ordered.push((*name, *program));
                    stack.pop();
                    continue;
                };
                let Handler::Program {
                    name: handler,
                    name_span,
                } = &binding.handler
                else {
                    continue;
                };
                if visited.contains(handler.as_str()) {
                    continue;
                }
                if let Some(position) = stack.iter().position(|(name, ..)| name == handler) {
                    return Err(Error {
                        span: name_span.clone(),
                        kind: ErrorKind::Cycle(
                            stack[position..]
                                .iter()
                                .map(|(name, ..)| (*name).to_owned())
                                .collect::<Vec<_>>(),
                        ),
                    });
                }
                let Some(program) = self.programs.get(handler) else {
                    return Err(Error {
                        span: name_span.clone(),
                        kind: ErrorKind::UnknownProgram(handler.clone()),
                    });
                };
                stack.push((handler, program, program.interfaces.values()));
            }
        }

        Ok(ordered)
    }
}

/// Error returned when a document can't be parsed or isn't valid.
///
/// The implementation of `Display` doesn't mention the location of the error. Use [`Diagnostic`]
/// in order to show it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    /// Range of bytes in the source of the document that the error is about.
    pub span: Range<usize>,
    /// What is wrong.
    pub kind: ErrorKind,
}

/// See [`Error::kind`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorKind {
    /// The document isn't valid TOML. Contains a description of the problem.
    Syntax(String),
    /// A mandatory field is missing.
    MissingField(&'static str),
    /// A field isn't part of the format.
    UnknownField(String),
    /// A value doesn't have the expected type.
    WrongType {
        /// Name of the type that was expected.
        expected: &'static str,
        /// Name of the type of the value.
        found: &'static str,
    },
    /// A hash isn't made of 64 lowercase hexadecimal digits.
    InvalidHash,
    /// The `type` of a handler is neither `program` nor `system`.
    UnknownHandlerType(String),
    /// The handler of an interface, or a program of `machine-id-handler`, of
    /// `programs-fetch-handler`, or of `programs-compilation-cache`, isn't in the document.
    UnknownProgram(String),
    /// Each program of the list uses an interface handled by the next one, and the last program
    /// uses an interface handled by the first one. Never empty.
    Cycle(Vec<String>),
}

impl fmt::Display for Error {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.kind, f)
    }
}

impl core::error::Error for Error {}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ErrorKind::Syntax(message) => write!(f, "invalid TOML: {message}"),
            ErrorKind::MissingField(field) => write!(f, "missing field `{field}`"),
            ErrorKind::UnknownField(field) => write!(f, "unknown field `{field}`"),
            ErrorKind::WrongType { expected, found } => {
                write!(f, "expected a {expected}, found a value of type {found}")
            }
            ErrorKind::InvalidHash => {
                write!(f, "a hash must be 64 lowercase hexadecimal digits")
            }
            ErrorKind::UnknownHandlerType(ty) => write!(
                f,
                "unknown handler type `{ty}`, expected `program` or `system`"
            ),
            ErrorKind::UnknownProgram(name) => {
                write!(f, "no program named `{name}` in the document")
            }
            ErrorKind::Cycle(names) => {
                write!(f, "cycle between programs: ")?;
                for name in names {
                    write!(f, "`{name}` uses ")?;
                }
                match names.first() {
                    Some(first) => write!(f, "`{first}`"),
                    None => Ok(()),
                }
            }
        }
    }
}

/// Implements `Display` by showing a message alongside the line of the document that it is about.
#[derive(Debug, Clone)]
pub struct Diagnostic<'a, TMessage> {
    /// Source of the document.
    pub source: &'a str,
    /// Range of bytes in [`Diagnostic::source`] that the message is about. If it covers multiple
    /// lines, only the first one is shown.
    pub span: Range<usize>,
    /// Message to show.
    pub message: TMessage,
}

impl<TMessage: fmt::Display> fmt::Display for Diagnostic<'_, TMessage> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let start = self.source.floor_char_boundary(self.span.start);
        let (before, after) = self.source.split_at(start);
        let line_number = before.matches('\n').count() + 1;
        let line_start = before.rfind('\n').map_or(0, |position| position + 1);
        let line = self.source[line_start..].lines().next().unwrap_or("");
        let before_in_line = &before[line_start..];
        // At least one character is always underlined, even if the span is empty.
        let underlined_len = after
            .char_indices()
            .take_while(|(offset, chr)| start + offset < self.span.end && *chr != '\n')
            .count()
            .max(1);

        let margin = line_number.checked_ilog10().map_or(1, |digits| digits + 1);
        let margin = usize::try_from(margin).unwrap_or_else(|_| unreachable!());
        writeln!(
            f,
            "line {line_number}, column {}: {}",
            before_in_line.chars().count() + 1,
            self.message
        )?;
        writeln!(f, "{:margin$} |", "")?;
        writeln!(f, "{line_number} | {line}")?;
        write!(f, "{:margin$} | ", "")?;
        // Tabs are kept, so that the underlining is aligned no matter how wide they are.
        for chr in before_in_line.chars() {
            write!(f, "{}", if chr == '\t' { '\t' } else { ' ' })?;
        }
        write!(f, "{:^<underlined_len$}", "")
    }
}

/// Returns the location of a key of a table.
///
/// # Panic
///
/// Panics if the table doesn't contain the key, or if the table doesn't come from a
/// [`toml_edit::Document`].
fn key_span(table: &dyn toml_edit::TableLike, key: &str) -> Range<usize> {
    table
        .key(key)
        .and_then(toml_edit::Key::span)
        .unwrap_or_else(|| panic!("no location for the key `{key}`"))
}

/// Returns an error if the item isn't a table. `key_span` is the location of its key.
fn expect_table(
    item: &toml_edit::Item,
    key_span: Range<usize>,
) -> Result<&dyn toml_edit::TableLike, Error> {
    item.as_table_like().ok_or_else(|| Error {
        span: item.span().unwrap_or(key_span),
        kind: ErrorKind::WrongType {
            expected: "table",
            found: item.type_name(),
        },
    })
}

/// Returns the string and its location, or an error if the item isn't a string. `key_span` is the
/// location of its key.
fn expect_string(
    item: &toml_edit::Item,
    key_span: Range<usize>,
) -> Result<(&str, Range<usize>), Error> {
    // Some tables don't have a location, as they can be defined in multiple places.
    let span = item.span().unwrap_or(key_span);
    match item.as_str() {
        Some(string) => Ok((string, span)),
        None => Err(Error {
            span,
            kind: ErrorKind::WrongType {
                expected: "string",
                found: item.type_name(),
            },
        }),
    }
}

/// Parses 64 lowercase hexadecimal digits. Returns `None` if the format is invalid.
fn parse_hash(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut hash = [0u8; 32];
    for (byte, digits) in hash.iter_mut().zip(hex.as_bytes().as_chunks::<2>().0) {
        for digit in digits {
            let nibble = match digit {
                b'0'..=b'9' => digit - b'0',
                b'a'..=b'f' => digit - b'a' + 10,
                _ => return None,
            };
            *byte = (*byte << 4) | nibble;
        }
    }
    Some(hash)
}
