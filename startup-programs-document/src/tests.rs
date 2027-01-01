// Copyright 2026  Pierre Krieger

#![cfg(test)]

use super::{Diagnostic, ErrorKind, Handler};
use alloc::{collections::BTreeMap, format, string::String, vec::Vec};

/// Generates random documents, some of which contain an error, and compares the outcome of the
/// parsing and validation with what is expected.
#[test]
fn fuzz() {
    // State of the xorshift random number generator.
    let mut rng = 0x2545_f491_4f6c_dd1du64;
    // Number of documents without any error, with an unknown program as the handler of an interface or
    // in `programs-fetch-handler` or `programs-compilation-cache`, with a cycle, and with each
    // of the injected errors, to make sure that everything is covered.
    let mut num_valid = 0;
    let mut num_unknown = 0;
    let mut num_unknown_designated = 0;
    let mut num_injected_designated = [[0; 4]; 2];
    let mut num_cycles = 0;
    let mut num_injected = [0; 14];

    for _ in 0..20000 {
        // `picks` are random numbers used for the choices that affect the whole document.
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let picks = rng.to_le_bytes().map(usize::from);
        let num_programs = picks[0] % 7;
        // Handlers are most of the time programs with a lower index, which can't form a cycle.
        let allow_cycles = picks[1] % 4 == 0;
        // Program into which an error is injected, and which error.
        let injected = (picks[2] % 2 == 0 && num_programs != 0)
            .then(|| (picks[3] % num_programs, picks[4] % num_injected.len()));

        // Names contain characters that need to be quoted and characters of multiple bytes.
        let names = (0..num_programs)
            .map(|index| format!("é .{index}"))
            .collect::<Vec<_>>();

        let mut source = String::from("# ünïcode\n");
        // Programs of `programs-fetch-handler` and of `programs-compilation-cache`, starting with the
        // designated program itself. Sometimes contains a program that doesn't exist, or the same
        // program multiple times. Empty if the table is missing.
        let mut designated = [Vec::new(), Vec::new()];
        // Index of the table that contains an error, and which error. Only the first one is reported.
        let mut designated_error = None;
        for (table, key) in ["programs-fetch-handler", "programs-compilation-cache"]
            .into_iter()
            .enumerate()
        {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let picks = rng.to_le_bytes().map(usize::from);
            designated[table] = picks[1..]
                .iter()
                .take(picks[0] % 5)
                .map(|pick| {
                    names
                        .get(pick % num_programs.max(1))
                        .filter(|_| pick % 16 != 15)
                        .cloned()
                        .unwrap_or_else(|| String::from("missing designated"))
                })
                .collect::<Vec<_>>();
            let [name, after @ ..] = &designated[table][..] else {
                continue;
            };
            let after = after
                .iter()
                .map(|name| format!("\"{name}\""))
                .collect::<Vec<_>>();
            let error = (picks[7] >= 240).then_some(picks[7] % 4);
            source.push_str(&match error {
                None if after.is_empty() => format!("{key} = {{ name = \"{name}\" }}\n"),
                None => format!(
                    "{key} = {{ name = \"{name}\", after = [{}] }}\n",
                    after.join(", ")
                ),
                Some(0) => format!("{key} = {{ after = [] }}\n"),
                Some(1) => format!("{key} = {{ name = \"a\", after = 51 }}\n"),
                Some(2) => format!("{key} = {{ name = \"a\", after = [\"b\", 51] }}\n"),
                Some(_) => format!("{key} = {{ name = \"a\", foo = 51 }}\n"),
            });
            if let (None, Some(error)) = (designated_error, error) {
                designated_error = Some((table, error));
            }
        }
        if num_programs == 0 {
            source.push_str("[programs]\n");
        }
        // For each program, for each interface, the name of the program that handles it or `None`
        // for the system. Also contains the hash and whether the compilation can be cached.
        let mut expected = Vec::<([u8; 32], BTreeMap<[u8; 32], Option<String>>, bool)>::new();
        // Text that the injected error must point to, and error.
        let mut expected_error = None;

        for (index, name) in names.iter().enumerate() {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let picks = rng.to_le_bytes().map(usize::from);
            let hash = [rng.to_le_bytes()[0]; 32];
            let hash_hex = format!("{:02x}", hash[0]).repeat(32);
            let inject = injected.and_then(|(program, error)| (program == index).then_some(error));

            let mut hash_line = format!("hash = \"{hash_hex}\"\n");
            match inject {
                Some(0) => {
                    hash_line.clear();
                    expected_error = Some((format!("\"{name}\""), ErrorKind::MissingField("hash")));
                }
                Some(1) => {
                    hash_line = format!("hash = \"{}\"\n", &hash_hex[1..]);
                    expected_error =
                        Some((format!("\"{}\"", &hash_hex[1..]), ErrorKind::InvalidHash));
                }
                Some(2) => {
                    hash_line = String::from("hash = 5123\n");
                    expected_error = Some((
                        String::from("5123"),
                        ErrorKind::WrongType {
                            expected: "string",
                            found: "integer",
                        },
                    ));
                }
                Some(3) => {
                    hash_line.push_str("other = true\n");
                    expected_error = Some((
                        String::from("other"),
                        ErrorKind::UnknownField(String::from("other")),
                    ));
                }
                Some(13) => {
                    hash_line.push_str("cache-compilation = 51\n");
                    expected_error = Some((
                        String::from("51"),
                        ErrorKind::WrongType {
                            expected: "boolean",
                            found: "integer",
                        },
                    ));
                }
                _ => {}
            }
            let cache_compilation =
                (inject != Some(13) && picks[6] % 3 != 0).then_some(picks[6] % 3 == 1);
            if let Some(value) = cache_compilation {
                hash_line.push_str(&format!("cache-compilation = {value}\n"));
            }

            let mut interfaces = BTreeMap::new();
            let mut bindings = Vec::new();
            for (interface, pick) in (0xa0u8..).zip(&picks[1..]).take(picks[0] % 5) {
                let handler = match pick % 32 {
                    0 => Some(String::from("missing")),
                    1..=8 => None,
                    _ if allow_cycles => names.get(pick / 32 % names.len()).cloned(),
                    _ => names[..index].get(pick / 32).cloned(),
                };
                bindings.push((
                    format!("{interface:02x}").repeat(32),
                    match &handler {
                        Some(name) => format!("{{ type = \"program\", name = \"{name}\" }}"),
                        None => String::from("{ type = \"system\" }"),
                    },
                ));
                interfaces.insert([interface; 32], handler);
            }
            let bad_interface = "bb".repeat(32);
            let bad_binding = match inject {
                Some(4) => Some((
                    "{ type = \"foo\" }",
                    "\"foo\"",
                    ErrorKind::UnknownHandlerType(String::from("foo")),
                )),
                Some(5) => Some((
                    "{ type = \"program\" }",
                    bad_interface.as_str(),
                    ErrorKind::MissingField("name"),
                )),
                Some(6) => Some((
                    "{ type = \"system\", name = \"x\" }",
                    "name = \"x\"",
                    ErrorKind::UnknownField(String::from("name")),
                )),
                Some(7) => Some((
                    "{}",
                    bad_interface.as_str(),
                    ErrorKind::MissingField("type"),
                )),
                Some(8) => Some((
                    "[41, 42]",
                    "[41, 42]",
                    ErrorKind::WrongType {
                        expected: "table",
                        found: "array",
                    },
                )),
                _ => None,
            };
            if let Some((binding, span, error)) = bad_binding {
                bindings.push((bad_interface.clone(), String::from(binding)));
                // Only the key is underlined, and not its value.
                let span = if span.starts_with("name") {
                    "name"
                } else {
                    span
                };
                expected_error = Some((String::from(span), error));
            }
            if let Some(9) = inject {
                let interface = "AB".repeat(32);
                bindings.push((interface.clone(), String::from("{ type = \"system\" }")));
                expected_error = Some((interface, ErrorKind::InvalidHash));
            }

            // Use all the different ways to write tables.
            match picks[7] % 3 {
                0 => {
                    source.push_str(&format!("[programs.\"{name}\"]\n{hash_line}"));
                    source.push_str(&format!("[programs.\"{name}\".interfaces]\n"));
                    for (interface, handler) in &bindings {
                        source.push_str(&format!("{interface} = {handler}\n"));
                    }
                }
                1 => {
                    source.push_str(&format!("[programs.\"{name}\"]\n{hash_line}"));
                    for (interface, handler) in &bindings {
                        source.push_str(&format!("interfaces.{interface} = {handler}\n"));
                    }
                }
                _ => {
                    source.push_str(&format!("[programs.\"{name}\"]\r\n{hash_line}"));
                    let bindings = bindings
                        .iter()
                        .map(|(interface, handler)| format!("{interface} = {handler}"))
                        .collect::<Vec<_>>();
                    source.push_str(&format!("interfaces = {{ {} }}\n", bindings.join(", ")));
                }
            }
            expected.push((hash, interfaces, cache_compilation.unwrap_or(true)));
        }

        if let Some((table, error)) = designated_error {
            let (text, kind) = [
                (
                    ["programs-fetch-handler", "programs-compilation-cache"][table],
                    ErrorKind::MissingField("name"),
                ),
                (
                    "51",
                    ErrorKind::WrongType {
                        expected: "array",
                        found: "integer",
                    },
                ),
                (
                    "51",
                    ErrorKind::WrongType {
                        expected: "string",
                        found: "integer",
                    },
                ),
                ("foo", ErrorKind::UnknownField(String::from("foo"))),
            ][error]
                .clone();
            let Err(error_found) = super::parse(&source) else {
                panic!("{source}")
            };
            assert_eq!(error_found.kind, kind, "{source}");
            assert_eq!(source[error_found.span], *text, "{source}");
            num_injected_designated[table][error] += 1;
            continue;
        }

        match injected {
            Some((_, 10)) => {
                source.push_str("[other]\n");
                expected_error = Some((
                    String::from("other"),
                    ErrorKind::UnknownField(String::from("other")),
                ));
            }
            Some((_, 11)) => {
                source = String::from("# nothing\n");
                expected_error = Some((String::new(), ErrorKind::MissingField("programs")));
            }
            Some((_, 12)) => {
                source.push_str("[programs.x]\nhash = @\n");
                expected_error = Some((String::from("@"), ErrorKind::Syntax(String::new())));
            }
            _ => {}
        }

        if let Some((expected_text, mut expected_kind)) = expected_error {
            let Err(error) = super::parse(&source) else {
                panic!("{source}")
            };
            // The message of syntax errors is up to the TOML parser.
            if let (ErrorKind::Syntax(expected), ErrorKind::Syntax(message)) =
                (&mut expected_kind, &error.kind)
            {
                expected.clone_from(message);
            }
            assert_eq!(error.kind, expected_kind, "{source}");
            assert_eq!(source[error.span.clone()], expected_text, "{source}");

            let line_number = source[..error.span.start].matches('\n').count() + 1;
            let diagnostic = format!(
                "{}",
                Diagnostic {
                    source: &source,
                    span: error.span.clone(),
                    message: &error,
                }
            );
            let lines = diagnostic.lines().collect::<Vec<_>>();
            assert!(lines[0].starts_with(&format!("line {line_number}, column ")));
            assert!(lines[0].ends_with(&format!("{error}")));
            // What is underlined is the text that the error is about.
            let underlined = lines[2]
                .chars()
                .zip(lines[3].chars())
                .filter(|(_, underline)| *underline == '^')
                .map(|(chr, _)| chr)
                .collect::<String>();
            if !expected_text.is_empty() {
                assert_eq!(underlined, expected_text, "{diagnostic}");
            }
            if let Some((_, error)) = injected {
                num_injected[error] += 1;
            }
            continue;
        }

        let document = super::parse(&source).unwrap_or_else(|err| panic!("{err}\n{source}"));
        assert_eq!(document.programs.len(), names.len());
        for (parsed, expected) in [
            &document.programs_fetch_handler,
            &document.programs_compilation_cache,
        ]
        .into_iter()
        .zip(&designated)
        {
            let parsed = parsed
                .iter()
                .flat_map(|program| {
                    core::iter::once((program.name.clone(), program.name_span.clone()))
                        .chain(program.after.iter().cloned())
                })
                .collect::<Vec<_>>();
            assert!(parsed.iter().map(|(name, _)| name).eq(expected));
            for (name, span) in parsed {
                assert_eq!(source[span], format!("\"{name}\""));
            }
        }
        for (name, (hash, interfaces, cache_compilation)) in names.iter().zip(&expected) {
            let program = &document.programs[name];
            assert_eq!(program.cache_compilation, *cache_compilation);
            assert_eq!(source[program.name_span.clone()], format!("\"{name}\""));
            assert_eq!(program.hash, *hash);
            assert_eq!(
                source[program.hash_span.clone()],
                format!("\"{}\"", format!("{:02x}", hash[0]).repeat(32))
            );
            assert_eq!(program.interfaces.len(), interfaces.len());
            for (interface, handler) in interfaces {
                let binding = &program.interfaces[interface];
                assert_eq!(
                    source[binding.interface_span.clone()],
                    format!("{:02x}", interface[0]).repeat(32)
                );
                match (&binding.handler, handler) {
                    (Handler::System, None) => {}
                    (Handler::Program { name, name_span }, Some(expected)) => {
                        assert_eq!(name, expected);
                        assert_eq!(source[name_span.clone()], format!("\"{name}\""));
                    }
                    _ => panic!("{source}"),
                }
            }
        }

        // Start the programs whose handlers have all been started, until no progress is made.
        // What remains is part of a cycle, uses a program that doesn't exist, or uses one of these.
        let mut startable = Vec::<&str>::new();
        while let Some((name, _)) =
            names
                .iter()
                .zip(&expected)
                .find(|(name, (_, interfaces, _))| {
                    !startable.contains(&name.as_str())
                        && interfaces
                            .values()
                            .flatten()
                            .all(|handler| startable.contains(&handler.as_str()))
                })
        {
            startable.push(name);
        }

        assert_eq!(
            document.validate().err(),
            document.programs_by_start_order().err()
        );
        match document.programs_by_start_order() {
            Ok(ordered) => {
                assert_eq!(startable.len(), names.len(), "{source}");
                assert_eq!(ordered.len(), names.len());
                // The programs of `programs-fetch-handler` are only preceded with the programs that
                // they directly or indirectly use. The same is true for both tables together.
                for first in [designated[0].clone(), designated.concat()] {
                    let mut necessary = first.iter().map(String::as_str).collect::<Vec<_>>();
                    for (name, _) in ordered
                        .iter()
                        .rev()
                        .skip_while(|(name, _)| !first.iter().any(|n| n == name))
                    {
                        assert!(necessary.contains(name), "{source}");
                        for binding in document.programs[*name].interfaces.values() {
                            if let Handler::Program { name, .. } = &binding.handler {
                                necessary.push(name);
                            }
                        }
                    }
                }
                for (position, (name, program)) in ordered.iter().enumerate() {
                    assert_eq!(document.programs[*name], **program);
                    assert!(!ordered[..position].iter().any(|(other, _)| other == name));
                    for binding in program.interfaces.values() {
                        if let Handler::Program { name, .. } = &binding.handler {
                            assert!(ordered[..position].iter().any(|(other, _)| other == name));
                        }
                    }
                }
                num_valid += 1;
            }
            Err(error) => {
                if let ErrorKind::UnknownProgram(name) = &error.kind
                    && name == "missing designated"
                {
                    assert!(designated.iter().any(|names| names.contains(name)));
                    assert_eq!(&source[error.span], "\"missing designated\"");
                    num_unknown_designated += 1;
                    continue;
                }
                assert_ne!(startable.len(), names.len(), "{source}");
                match error.kind {
                    ErrorKind::UnknownProgram(name) => {
                        assert_eq!(name, "missing");
                        assert_eq!(&source[error.span], "\"missing\"");
                        num_unknown += 1;
                    }
                    ErrorKind::Cycle(cycle) => {
                        assert_eq!(source[error.span], format!("\"{}\"", cycle[0]));
                        for (user, handler) in cycle.iter().zip(cycle.iter().cycle().skip(1)) {
                            assert!(document.programs[user].interfaces.values().any(|binding| {
                                matches!(&binding.handler,
                                    Handler::Program { name, .. } if name == handler)
                            }));
                        }
                        num_cycles += 1;
                    }
                    _ => panic!("{source}"),
                }
            }
        }
    }

    assert!(num_valid > 500, "{num_valid}");
    assert!(num_unknown > 500, "{num_unknown}");
    assert!(num_unknown_designated > 500, "{num_unknown_designated}");
    assert!(num_cycles > 500, "{num_cycles}");
    assert!(
        num_injected_designated.iter().flatten().all(|n| *n > 50),
        "{num_injected_designated:?}"
    );
    assert!(num_injected.iter().all(|n| *n > 100), "{num_injected:?}");
}
