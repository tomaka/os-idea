// Copyright 2026  Pierre Krieger

interface_bindings::interface_bindings!("../../interfaces/test.cddl");

fn main() {
    test::emit_hello_request(&test::HelloRequest("hello world"));
}
