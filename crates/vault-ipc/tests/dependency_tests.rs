//! AC-3: `vault-ipc` links no other pvault crate and nothing cryptographic, storage- or
//! network-related, so `pvault-ui` can depend on it without crossing the ADR-0003 UI Boundary
//! Rule (`SEC-OFFLINE-001`, `SEC-ISOL-001`)
//!
//! Reads the resolved graph with `cargo tree --offline`: no network access, nothing built

use std::path::Path;
use std::process::Command;

/// Crates `pvault-ui` must never link (ADR-0003)
const FORBIDDEN: [&str; 4] = [
    "vault-crypto",
    "vault-format",
    "vault-storage",
    "vault-core",
];

/// Everything `vault-ipc` may link: itself, `zeroize`, and the proc-macro toolchain of
/// `zeroize`'s derive macros, which runs at compile time only
const ALLOWED: [&str; 7] = [
    "vault-ipc",
    "zeroize",
    "zeroize_derive",
    "proc-macro2",
    "quote",
    "syn",
    "unicode-ident",
];

/// Package names in `vault-ipc`'s normal and build dependency graph, itself included
fn linked_crates() -> Vec<String> {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let output = Command::new(env!("CARGO"))
        .args(["tree", "--offline", "--manifest-path"])
        .arg(&manifest)
        .args(["--package", "vault-ipc", "--edges", "normal,build"])
        .args(["--prefix", "none", "--format", "{p}"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "cargo tree failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut names: Vec<String> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .map(str::to_owned)
        .collect();
    names.sort();
    names.dedup();
    names
}

#[test]
fn links_no_crypto_format_storage_or_core_crate() {
    let linked = linked_crates();
    assert!(linked.iter().any(|name| name == "vault-ipc"), "{linked:?}");
    for forbidden in FORBIDDEN {
        assert!(
            !linked.iter().any(|name| name == forbidden),
            "vault-ipc links {forbidden}: {linked:?}"
        );
    }
}

#[test]
fn links_nothing_beyond_zeroize() {
    let linked = linked_crates();
    let unexpected: Vec<&String> = linked
        .iter()
        .filter(|name| !ALLOWED.contains(&name.as_str()))
        .collect();
    assert!(
        unexpected.is_empty(),
        "vault-ipc gained dependencies: {unexpected:?}"
    );
}
