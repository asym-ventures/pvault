//! The core stays headless and offline: it links nothing beyond the five pvault crates below it
//! and what they already link, no UI, terminal, network, async or Python crate, and its
//! sources open no sockets and read no paths (ADR-0003, `SEC-OFFLINE-001`, `INV-04`,
//! `FR-UI-001`)
//!
//! Reads the resolved graph with `cargo tree --offline`: no network access, nothing built

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;

/// The pvault crates vault-core sits on (ADR-0003)
const PVAULT_DEPS: [&str; 5] = [
    "vault-crypto",
    "vault-format",
    "vault-storage",
    "vault-platform",
    "vault-ipc",
];

/// UI toolkits, terminal renderers, webviews, HTTP, TLS, async runtimes and Python bindings
const FORBIDDEN: [&str; 36] = [
    "gtk",
    "gtk4",
    "gdk",
    "glib",
    "qt_core",
    "egui",
    "eframe",
    "iced",
    "slint",
    "winit",
    "fltk",
    "ratatui",
    "crossterm",
    "termion",
    "cursive",
    "wry",
    "tao",
    "tauri",
    "webkit2gtk",
    "reqwest",
    "hyper",
    "ureq",
    "http",
    "h2",
    "url",
    "rustls",
    "native-tls",
    "openssl",
    "socket2",
    "curl",
    "tokio",
    "async-std",
    "smol",
    "mio",
    "futures",
    "pyo3",
];

/// Socket, network and path I/O APIs: the core gets storage and every host input injected
const FORBIDDEN_IN_SOURCE: [&str; 13] = [
    "std::net",
    "UnixStream",
    "UnixListener",
    "UnixDatagram",
    "TcpStream",
    "TcpListener",
    "UdpSocket",
    "read_message",
    "write_message",
    "std::fs",
    "File::",
    "OpenOptions",
    "libc::",
];

/// Package names in `package`'s normal and build dependency graph, itself included
fn linked_crates(package: &str) -> BTreeSet<String> {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let output = Command::new(env!("CARGO"))
        .args(["tree", "--offline", "--manifest-path"])
        .arg(&manifest)
        .args(["--package", package, "--edges", "normal,build"])
        .args(["--prefix", "none", "--format", "{p}"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "cargo tree failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .map(str::to_owned)
        .collect()
}

#[test]
fn links_nothing_its_pvault_dependencies_do_not_already_link() {
    let core = linked_crates("vault-core");
    for dep in PVAULT_DEPS {
        assert!(
            core.contains(dep),
            "vault-core does not link {dep}: {core:?}"
        );
    }
    let below: BTreeSet<String> = PVAULT_DEPS.into_iter().flat_map(linked_crates).collect();
    let added: Vec<&String> = core
        .iter()
        .filter(|name| *name != "vault-core" && !below.contains(*name))
        .collect();
    assert!(
        added.is_empty(),
        "vault-core gained dependencies: {added:?}"
    );
}

#[test]
fn links_no_ui_network_async_or_python_crate() {
    let core = linked_crates("vault-core");
    for forbidden in FORBIDDEN {
        assert!(!core.contains(forbidden), "vault-core links {forbidden}");
    }
}

#[test]
fn sources_open_no_sockets_and_read_no_paths() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut scanned = 0;
    for entry in fs::read_dir(&src).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|ext| ext != "rs") {
            continue;
        }
        let text = fs::read_to_string(&path).unwrap();
        for api in FORBIDDEN_IN_SOURCE {
            assert!(!text.contains(api), "{} uses {api}", path.display());
        }
        scanned += 1;
    }
    assert!(scanned >= 6, "only {scanned} source files scanned");
}
