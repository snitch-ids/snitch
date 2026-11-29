//! Provides the BPF object (`../snitch-ebpf`) as `SNITCH_BPF_OBJECT`.
//!
//! - `SNITCH_BPF_OBJ=<path>`: use a prebuilt object (Yocto: meta-snitch's
//!   cargo-bpf class builds it with the target's Rust and LLVM).
//! - otherwise: build `snitch-ebpf` here with
//!   `cargo +nightly build -Z build-std=core --target bpfel-unknown-none`.
//!   Needs the nightly toolchain with `rust-src`, and `bpf-linker` on PATH.
//!   bpf-linker must handle the nightly's LLVM. A pair that works
//!   (bpf-linker 0.10 uses the LLVM of the rustc that runs it):
//!
//!   rustup toolchain install nightly-2026-03-13 --component rust-src
//!   cargo install bpf-linker@0.10.2 --locked
//!   export SNITCH_BPF_TOOLCHAIN=nightly-2026-03-13
//!
//! - `SNITCH_BPF_TOOLCHAIN`: the toolchain for that build (default `nightly`).
use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=SNITCH_BPF_OBJ");
    println!("cargo:rerun-if-env-changed=SNITCH_BPF_TOOLCHAIN");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        panic!("snitch-ebpf-loader is Linux only");
    }

    if let Some(obj) = env::var_os("SNITCH_BPF_OBJ") {
        let obj = PathBuf::from(obj);
        if !obj.is_file() {
            panic!("SNITCH_BPF_OBJ={} is not a file", obj.display());
        }
        println!("cargo:rerun-if-changed={}", obj.display());
        println!("cargo:rustc-env=SNITCH_BPF_OBJECT={}", obj.display());
        return;
    }

    let root = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap())
        .parent()
        .unwrap()
        .to_owned();
    let manifest = root.join("snitch-ebpf/Cargo.toml");
    for p in [
        "snitch-ebpf/src",
        "snitch-ebpf/Cargo.toml",
        "snitch-ebpf/Cargo.lock",
        "snitch-ebpf-common/src",
    ] {
        println!("cargo:rerun-if-changed={}", root.join(p).display());
    }
    let target_dir = PathBuf::from(env::var("OUT_DIR").unwrap()).join("ebpf");

    let toolchain = env::var("SNITCH_BPF_TOOLCHAIN").unwrap_or_else(|_| "nightly".to_string());
    let mut cmd = Command::new("cargo");
    cmd.arg(format!("+{toolchain}"))
        .args(["build", "--release", "-Z", "build-std=core"])
        .args(["--target", "bpfel-unknown-none"])
        .arg("--manifest-path")
        .arg(&manifest)
        .arg("--target-dir")
        .arg(&target_dir);
    if env::var("PROFILE").as_deref() == Ok("release") {
        cmd.arg("--locked");
    }
    // Settings meant for the host build must not leak into the BPF build.
    for var in [
        "RUSTC",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_BUILD_TARGET",
        "CARGO_TARGET_DIR",
        "RUSTUP_TOOLCHAIN",
    ] {
        cmd.env_remove(var);
    }
    let status = cmd
        .status()
        .unwrap_or_else(|e| panic!("running cargo +{toolchain} for snitch-ebpf: {e}"));
    if !status.success() {
        panic!(
            "building snitch-ebpf with {toolchain} failed ({status}). Needs {toolchain} with \
             rust-src and bpf-linker (see build.rs), or set SNITCH_BPF_OBJ to a prebuilt object."
        );
    }
    let obj = target_dir.join("bpfel-unknown-none/release/snitch-ebpf");
    assert!(Path::new(&obj).is_file(), "{} missing", obj.display());
    println!("cargo:rustc-env=SNITCH_BPF_OBJECT={}", obj.display());
}
