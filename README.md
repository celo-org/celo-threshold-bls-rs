# Threshold BLS Signatures

## Overview

This crate provides libraries and command line interfaces for producing threshold BLS signatures. The signatures can also be [blind](https://en.wikipedia.org/wiki/Blind_signature) in order to preserve the privacy of the user asking for a signature from another set of parties.

> **Note:** The DKG (Distributed Key Generation) crates have been removed from this repository as they were unstable and not necessary for the BLS crates to work. They were removed in commit [a911f40f0fd31fabae197016b87640f2fdcf1c9f](https://github.com/celo-org/celo-threshold-bls-rs/commit/a911f40f0fd31fabae197016b87640f2fdcf1c9f).

## Building with Docker

The project includes a [justfile](https://just.systems) that supports building for multiple platforms using Docker. All built libraries are placed in the `output` directory, organized by platform. Run `just` to list the available recipes.

Install `just` with your package manager (`brew install just`, `cargo install just`) or with the
[install script](https://just.systems/man/en/pre-built-binaries.html):

```sh
curl --proto '=https' --tlsv1.2 -sSf https://just.systems/install.sh | bash -s -- --to ~/bin
```

### Clean Build

To clean the output directory before building:

```sh
just clean
```

### Build All Platforms

```sh
just all
```

This builds the libraries for all supported platforms.

### Running Tests

The tests run natively, including on Apple Silicon:

```sh
cargo test --workspace --all-features
```

To run them in the linux/amd64 build image instead, which is what CI builds against:

```sh
just test
```

### WASM Build

```sh
just wasm
```

This builds WebAssembly bindings that can be used with Node.js and places them in `output/wasm`.

### JVM Build

```sh
just jvm
```

This builds JVM-compatible libraries and places them in `output/jvm`.

### Minimum mobile OS versions

The mobile builds target:

- **Android**: API level 24 (Android 7.0) — set via `android_api` in the `justfile`
- **iOS**: 15.2 — set via `ios_deployment_target` in the same file

### iOS Build

```sh
just ios
```

This builds `output/ios/BlindThresholdBls.xcframework` and a zip of it. The xcframework holds a static library for arm64 devices and one for the simulator (arm64 and x86_64), each with `threshold.h` and a module map, so Swift and Objective-C code can `import BlindThresholdBls` without a bridging header. iOS builds need a macOS host with Xcode; they cannot run in Docker.

`just check-ios-xcframework` then compiles a small Swift caller and links it against every slice.

### Android Build

```sh
just android
```

This builds dynamic libraries for Android architectures (x86, x86_64, arm64-v8a, and armeabi-v7a) and places them in `output/android`.

### Docker Build

The docker image used for building the libraries can be built separately if needed:

```sh
just build-docker-image
```

### Rust version

Rust 1.99.1 is used by default and tested for all builds. If desired, you can build with a different Rust version by setting the `RUST_VERSION` env var:

```sh
just RUST_VERSION=1.99.1 all
```

## Directory Structure

This repository contains Rust crates that implement threshold BLS signatures. The high-level structure of the repository is as follows:

- [`celo-threshold-bls`](crates/celo-threshold-bls): (blind) threshold BLS
  signatures for BLS12-377, published on
  [crates.io](https://crates.io/crates/celo-threshold-bls). The API
  documentation, with worked examples for plain, blind and threshold signing, is
  the crate-level rustdoc in [`src/lib.rs`](crates/celo-threshold-bls/src/lib.rs);
  `cargo doc --open` renders it.
- [`celo-threshold-bls-ffi`](crates/celo-threshold-bls-ffi): FFI and WASM
  bindings to `celo-threshold-bls` for cross platform interoperability. Its
  [README](crates/celo-threshold-bls-ffi/README.md) covers building and
  consuming each binding surface.

## Wire format

Every value the bindings exchange crosses as bytes, and those layouts are public
API: [`docs/wire-format.md`](docs/wire-format.md) documents each one, what pins
it, and what changes it.

## Disclaimers

**This software has not been audited. Use at your own risk.**
