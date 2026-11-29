# Building

## snitch on the host

snitch builds with stable Rust (`rust-toolchain.toml`). The BPF programs
need nightly with `rust-src` and `bpf-linker`, and bpf-linker must handle
the nightly's LLVM. This pair works (CI uses it): bpf-linker 0.10 uses the
LLVM of the rustc that runs it. Newer bpf-linker releases need a system
LLVM that matches the nightly.

```sh
rustup toolchain install nightly-2026-03-13 --component rust-src
cargo install bpf-linker@0.10.2 --locked
export SNITCH_BPF_TOOLCHAIN=nightly-2026-03-13

cargo build --release --features ebpf          # snitch with BPF support
cargo build --release -p snitch-ebpf-loader    # snitch-ebpf-load
cargo build --release                          # snitch without BPF (inotify only)
```

`snitch-ebpf-loader/build.rs` builds `snitch-ebpf` with `cargo +nightly`
(or `+$SNITCH_BPF_TOOLCHAIN`) for `bpfel-unknown-none` and embeds the
object. To use a prebuilt object instead, set `SNITCH_BPF_OBJ=<path>`
(Yocto does this).

| Cargo feature | What it does |
|---|---|
| `ebpf` | BPF modes (`--watch-ebpf`, `--watch` with BPF, the BPF parts of `--check`). Linux only. |

The BPF object is built **without BTF** on purpose. With BTF, root could
attach freplace or fentry programs to snitch's programs and replace them.

## In Yocto

meta-snitch's `snitch_git.bb` fetches the `main` branch at `SRCREV`.
It builds the BPF programs with `rust-native` (`cargo-bpf.bbclass`,
`-Z build-std=core`, `bpf-linker-native`) and passes them in with
`SNITCH_BPF_OBJ`. Nothing from the host's Rust is used.

The layer's own builds use [kas](https://kas.readthedocs.io):

```sh
export KAS_WORK_DIR=/path/to/build DL_DIR=/path/to/downloads SSTATE_DIR=/path/to/sstate
kas build kas/qemux86-64.yml
```

### A local checkout

```sh
SNITCH_SRC=$HOME/src/snitch/snitch \
  kas build kas/qemux86-64.yml:kas/snitch-src.yml
```

`kas/snitch-src.yml` uses externalsrc for `snitch` and `snitch-native`.
Don't edit the checkout while bitbake compiles it; run bitbake again
afterwards, and it notices the change.

### After changing snitch

- **`Cargo.lock` changed:** regenerate the crate list:
  ```sh
  cd meta-snitch/recipes-security/snitch
  ../../scripts/cargo-lock-to-crates-inc \
    --header "from snitch/Cargo.lock and snitch/snitch-ebpf/Cargo.lock" \
    ~/src/snitch/snitch/Cargo.lock ~/src/snitch/snitch/snitch-ebpf/Cargo.lock > snitch-crates.inc
  ```
- **Pushed new commits:** update `SRCREV` in `snitch_git.bb`.
- **Maps, events or `CONTROL` changed:** bump `ABI_VERSION`.

### Rust updates

The BPF build compiles `core` from `rust-native`'s sources, and the crates
the standard library workspace needs are listed in
`recipes-devtools/rust/rust-library-crates.inc`. When oe-core bumps Rust,
regenerate it:

```sh
curl -sSfLo /tmp/library-Cargo.lock \
  https://raw.githubusercontent.com/rust-lang/rust/<version>/library/Cargo.lock
scripts/cargo-lock-to-crates-inc --var RUST_LIBRARY_CRATES_VERSION=<version> \
  /tmp/library-Cargo.lock > recipes-devtools/rust/rust-library-crates.inc
```

`cargo-bpf.bbclass` refuses to build if the list doesn't match
`RUSTVERSION`.

Rust 1.94 (wrynose) pins **aya 0.14.0** and **aya-ebpf 0.2.1**. Newer
versions need a newer Rust; don't bump them without the toolchain.

## This book

The book is built with [mdBook](https://rust-lang.github.io/mdBook/):

```sh
cargo install mdbook        # or a release binary from GitHub
mdbook serve docs --open    # http://localhost:3000, rebuilds on change
mdbook build docs           # static HTML in docs/book/
```
