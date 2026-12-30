This repository contains a prototype for an operating system.

# Design principles

- Programs are in a cross-platform language (WebAssembly was chosen as it is popular).
- Programs are isolated on a very fine-grained basis, and privileges are per program and work on a whitelist basis. It must for example be explicitly stated that a web server has access to networking and to which port it has access to, and that it has access to a storage cache and on which path. Programs should not be able to look at what is happening beyond what is explicitly granted to them.
- It should not matter, except for performances, on which machine a program runs. It should be as easy to connect together programs running on multiple different machines than it is to connect together programs running on the same machine. Technologies such as Kubernetes should not be necessary, as operating systems should have its capabilities built-in.
- No usernames and passwords. Everything is based on public key cryptography. The only exception is that, for UI purposes, unlocking access to a cryptographic private key might require a password.
- Network routing should be mostly automatic. Machine identities rely on public key cryptography. Hiding machines behind routers is security by opacity and should not be a thing.
- Distributing programs should not be so difficult.

# AI disclaimer

The overwhelming majority of the code in this repository has been written by an LLM, with partial reviewing.
However, while the implementation details are LLM-written, the maintainer of this code (@tomaka) is in full control of the architecture of the code, such as the list of crates, the interfaces between them, etc. @tomaka has more than 10 years of experience with WebAssembly, graphics programming, and operating systems.

# Implementation

Because it is realistically not possible to reimplement all necessary hardware drivers, the OS is built on top of the Linux kernel, but **as an implementation detail**. That is, it must not be possible to determine whatsoever that Linux is running underneath (except of course if you're extracting the harddrive of the machine and looking at its content).
Future implementations could in principle be built more natively.

For message passing to be efficient, WebAssembly programs do not use high-level libraries such as Wasmtime (they are not no-std-friendly anyway) and are instead transpiled using Cranelift. This allows sharing memory between instances so that programs can directly write into each other's memory.

# Status

There's a compositor. DOOM and a browser are running. There's a peer-to-peer network.
