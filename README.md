# augur

[![](https://img.shields.io/github/stars/0xdea/augur.svg?style=flat&color=yellow)](https://github.com/0xdea/augur)
[![](https://img.shields.io/crates/v/augur?style=flat&color=green)](https://crates.io/crates/augur)
[![](https://img.shields.io/crates/d/augur?style=flat&color=red)](https://crates.io/crates/augur)
[![](https://img.shields.io/badge/ida-9.5-purple)](https://hex-rays.com/ida-pro)
[![](https://img.shields.io/badge/mastodon-%40raptor-blue.svg)](https://infosec.exchange/@raptor)
[![build](https://img.shields.io/github/actions/workflow/status/0xdea/augur/build.yml?label=build)](https://github.com/0xdea/augur/actions/workflows/build.yml)
[![doc](https://img.shields.io/docsrs/augur)](https://docs.rs/augur)

> "In fact, I've actually triggered buffer overflows by just entering my real name."
>
> -- A.

Augur is a blazing-fast IDA headless plugin that extracts strings and related pseudocode from a binary file.
It stores pseudocode of functions that reference strings in an organized directory tree.

![](https://raw.githubusercontent.com/0xdea/augur/master/.img/screen01.png)

## Features

- Blazing-fast, headless user experience courtesy of IDA 9.x and idalib-rs Rust bindings.
- Support for binary targets for any architecture implemented by IDA's Hex-Rays decompiler.
- Decompilation feature based on the API exported by [haruspex](https://github.com/0xdea/haruspex).
- All functions are decompiled upfront, to allow IDA to [recover additional strings](https://docs.hex-rays.com/release-notes/9_4#decompiler-strings).
- Pseudocode of each function that references a specific string is stored in a separate directory.
- Type definitions used by a decompiled function are dumped alongside its pseudocode in a matching `.h` file, when available.

## Articles

- <https://hex-rays.com/blog/divining-vulnerabilities-contributor-program>
- <https://hex-rays.com/blog/streamlining-vulnerability-research-idalib-rust-bindings>
- <https://hnsecurity.it/blog/streamlining-vulnerability-research-with-ida-pro-and-rust>

## See also

- <https://github.com/0xdea/rhabdomancer>
- <https://github.com/0xdea/haruspex>
- <https://docs.hex-rays.com/release-notes/9_0#headless-processing-with-idalib>
- <https://github.com/idalib-rs/idalib>

## Installing

The easiest way to get the latest release is via [crates.io](https://crates.io/crates/augur):

1. Download, install, and configure IDA (see <https://hex-rays.com/ida-pro>).
2. Install LLVM/Clang (see <https://rust-lang.github.io/rust-bindgen/requirements.html>).
3. On Linux/macOS, install as follows:
   ```sh
   export IDADIR=/path/to/ida # if not set, the build script will check common locations
   cargo install augur --locked
   ```
   On Windows, instead, use the following commands:
   ```powershell
   $env:LIBCLANG_PATH="\path\to\clang+llvm\bin"
   $env:PATH="\path\to\ida;$env:PATH"
   $env:IDADIR="\path\to\ida" # if not set, the build script will check common locations
   cargo install augur --locked
   ```

## Compiling

Alternatively, you can build from [source](https://github.com/0xdea/augur):

1. Download, install, and configure IDA (see <https://hex-rays.com/ida-pro>).
2. Install LLVM/Clang (see <https://rust-lang.github.io/rust-bindgen/requirements.html>).
3. On Linux/macOS, compile as follows:
   ```sh
   git clone --depth 1 https://github.com/0xdea/augur
   cd augur
   export IDADIR=/path/to/ida # if not set, the build script will check common locations
   cargo build --release --locked
   ```
   On Windows, instead, use the following commands:
   ```powershell
   git clone --depth 1 https://github.com/0xdea/augur
   cd augur
   $env:LIBCLANG_PATH="\path\to\clang+llvm\bin"
   $env:PATH="\path\to\ida;$env:PATH"
   $env:IDADIR="\path\to\ida" # if not set, the build script will check common locations
   cargo build --release --locked
   ```

## Usage

1. Make sure IDA is properly configured with a valid license.
2. Make sure the `IDADIR` environment variable is set if your IDA installation is in a non-standard location.
3. Run as follows:
   ```sh
   augur <binary_file>
   ```
4. Find the extracted pseudocode and type definitions of each decompiled function, organized by string, in the output
   directory next to `<binary_file>`, named after it with its extension, if any, replaced by `.str` (e.g., `foo.exe` and
   `foo` both produce `foo.str`, so binaries that differ only in their extension share the same output directory):
   ```sh
   vim foo.str
   code foo.str
   ```

## Compatibility

Only the latest IDA release is officially supported, but older versions may work as well. The following table
summarizes the latest compatible release for each IDA version:

| IDA version | Latest compatible release |
| ----------- | ------------------------- |
| v9.0.241217 | v0.2.3                    |
| v9.1.250226 | v0.6.2                    |
| v9.2.250908 | v0.7.5                    |
| v9.3.260213 | v0.8.1                    |
| v9.3.260327 | v0.9.0                    |
| v9.3.260421 | v0.9.3                    |
| v9.4.260714 | v1.0.0                    |
| v9.4.260915 | v1.0.0                    |
| v9.5.261026 | current release           |

Tested on Ubuntu Linux 24.04 (x86_64 and ARM64), macOS 26 Tahoe (ARM64), and Windows 11 (x86_64 and ARM64).

> [!NOTE]
> Check the [idalib-rs](https://github.com/idalib-rs/idalib) documentation for additional information.

## Credits

This project's development has been supported by the following organizations:

- [HN Security](https://hnsecurity.it)
- [Hex-Rays](https://hex-rays.com) via their [Contributor Program](https://hex-rays.com/contributor-program)

## Changelog

- [CHANGELOG.md](https://github.com/0xdea/augur/blob/master/CHANGELOG.md)

## TODO

- Allow users to choose to process string cross-references even if the decompiler is unavailable.
- Implement serialized output to facilitate automated parsing and analysis.
- Implement functionality similar to <https://github.com/joxeankoret/idamagicstrings>.
- Integrate with [oneiromancer](https://github.com/0xdea/oneiromancer).
- Support IDA 9.5's synthetic strings (e.g., strings built on the stack), which don't exist in the binary's bytes.
- Allow choosing which architecture to analyze in universal (fat) Mach-O binaries, since IDA picks one in batch mode
  (blocked by an IDA 9.5 bug, see <https://github.com/idalib-rs/idalib/issues/97>).
- Consider integrating [proptest](https://proptest-rs.github.io/proptest/intro.html) to complement unit testing.
