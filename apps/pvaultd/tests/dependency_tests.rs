//! AC-3: pvaultd stays headless and offline. It links nothing beyond the pvault crates it
//! serves and what they already link: no UI, terminal, network, async or Python crate. Its
//! sources use no network API and write no file of their own, and vault-ipc, the crate the UI
//! will link, still links no vault-core or crypto crate (ADR-0001, ADR-0003, `SEC-OFFLINE-001`,
//! `INV-04`, `FR-UI-001`, `PORT-CLEAN-001`)
//!
//! Reads the resolved graph with `cargo tree --offline`: no network access, nothing built

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;

/// The pvault crates pvaultd builds on (ADR-0003)
const PVAULT_DEPS: [&str; 5] = [
    "vault-core",
    "vault-ipc",
    "vault-platform",
    "vault-storage",
    "vault-crypto",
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

/// Network, name-resolution and syslog APIs, and file writes: storage writes the vault, and the
/// daemon itself creates only its socket
const FORBIDDEN_IN_SOURCE: [&str; 16] = [
    "std::net",
    "TcpStream",
    "TcpListener",
    "UdpSocket",
    "ToSocketAddrs",
    "AF_INET",
    "PF_INET",
    "getaddrinfo",
    "gethostbyname",
    "syslog",
    "/dev/log",
    "UnixDatagram",
    "File::create",
    "fs::write",
    ".write(true)",
    ".create(true)",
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
    let daemon = linked_crates("pvaultd");
    for dep in PVAULT_DEPS {
        assert!(
            daemon.contains(dep),
            "pvaultd does not link {dep}: {daemon:?}"
        );
    }
    let below: BTreeSet<String> = PVAULT_DEPS.into_iter().flat_map(linked_crates).collect();
    let added: Vec<&String> = daemon
        .iter()
        .filter(|name| *name != "pvaultd" && !below.contains(*name))
        .collect();
    assert!(added.is_empty(), "pvaultd gained dependencies: {added:?}");
}

#[test]
fn links_no_ui_network_async_or_python_crate() {
    let daemon = linked_crates("pvaultd");
    for forbidden in FORBIDDEN {
        assert!(!daemon.contains(forbidden), "pvaultd links {forbidden}");
    }
}

#[test]
fn vault_ipc_still_links_no_core_crypto_format_or_storage_crate() {
    let ipc = linked_crates("vault-ipc");
    for forbidden in [
        "vault-core",
        "vault-crypto",
        "vault-format",
        "vault-storage",
    ] {
        assert!(!ipc.contains(forbidden), "vault-ipc links {forbidden}");
    }
    assert!(!linked_crates("vault-platform").contains("vault-core"));
}

#[test]
fn sources_use_no_network_api_and_write_no_file() {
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
    assert!(scanned >= 10, "only {scanned} source files scanned");
}

#[test]
fn unsafe_code_is_denied_and_confined_to_one_module() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let lib = fs::read_to_string(src.join("lib.rs")).unwrap();
    assert!(lib.contains("#![deny(unsafe_code)]"));
    let main = fs::read_to_string(src.join("main.rs")).unwrap();
    assert!(!main.contains("unsafe"));
    for entry in fs::read_dir(&src).unwrap() {
        let path = entry.unwrap().path();
        if path.file_name().is_some_and(|name| name == "sys.rs") {
            continue;
        }
        let text = fs::read_to_string(&path).unwrap();
        assert!(
            !text.contains("unsafe {") && !text.contains("allow(unsafe_code)"),
            "{} has unsafe code",
            path.display()
        );
    }
}
