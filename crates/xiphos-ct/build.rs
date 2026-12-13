//! Compiles `shim.c`. With Valgrind's client-request headers the shim is real; without them it
//! is a set of no-ops, so that `cargo test --workspace` works on a machine without Valgrind.

use std::{env, path::PathBuf};

/// Directories that hold `valgrind/memcheck.h` on the platforms this has been run on.
const HEADER_SEARCH_DIRS: &[&str] = &["/usr/include", "/usr/local/include"];

fn main() {
    println!("cargo::rerun-if-changed=shim.c");
    println!("cargo::rerun-if-env-changed=VALGRIND_INCLUDE_DIR");

    let mut build = cc::Build::new();
    build.file("shim.c").warnings(true);

    // XIPHOS_CT_NO_VALGRIND forces the no-op shim, to test that the workspace builds on a
    // machine without the headers.
    println!("cargo::rerun-if-env-changed=XIPHOS_CT_NO_VALGRIND");
    let include = if env::var_os("XIPHOS_CT_NO_VALGRIND").is_some() {
        None
    } else {
        env::var_os("VALGRIND_INCLUDE_DIR")
            .map(PathBuf::from)
            .or_else(|| {
                HEADER_SEARCH_DIRS
                    .iter()
                    .map(PathBuf::from)
                    .find(|d| d.join("valgrind/memcheck.h").is_file())
            })
    };
    match include {
        Some(dir) => {
            build.include(dir);
        }
        None => {
            build.define("XIPHOS_CT_NO_VALGRIND", None);
        }
    }

    build.compile("xiphos_ct_shim");
}
