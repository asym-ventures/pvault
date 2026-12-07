//! AC-1: pvault-ui links vault-ipc, vault-platform and the ADR-0007 terminal stack and nothing
//! else: no vault-core, vault-crypto, vault-format or vault-storage, not even through a
//! dev-dependency, and no GUI toolkit, webview, network, HTTP, async runtime or Python crate.
//! Its sources use no network API and create no file, and every `unsafe` block sits in one
//! module (ADR-0003 rev 0.2.0, ADR-0007, `FR-UI-001`, `SEC-ISOL-001`, `SEC-OFFLINE-001`,
//! `INV-04`, `PORT-CLEAN-001`)
//!
//! Reads the resolved graph with `cargo tree --offline`: no network access, nothing built

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;

/// The pvault crates the UI may build on (ADR-0003)
const PVAULT_DEPS: [&str; 2] = ["vault-ipc", "vault-platform"];

/// The ADR-0007 terminal stack: termion with its numtoa, and unicode-width. libc and zeroize,
/// the UI's other direct dependencies, already come with vault-platform and vault-ipc
const UI_STACK: [&str; 3] = ["termion", "numtoa", "unicode-width"];

/// The crates that hold or handle keys, ciphertext and the vault file (ADR-0003)
const KEY_HOLDING: [&str; 4] = [
    "vault-core",
    "vault-crypto",
    "vault-format",
    "vault-storage",
];

/// GUI toolkits, other terminal stacks, webviews, HTTP, TLS, async runtimes and Python bindings
const FORBIDDEN: [&str; 40] = [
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
    "wgpu",
    "glow",
    "fltk",
    "ratatui",
    "crossterm",
    "cursive",
    "wry",
    "tao",
    "tauri",
    "webkit2gtk",
    "web-sys",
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
    "async-io",
    "smol",
    "mio",
    "futures",
    "zbus",
    "pyo3",
];

/// Network, name-resolution and syslog APIs, file writes, and the key-holding crates
const FORBIDDEN_IN_SOURCE: [&str; 20] = [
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
    "vault_core",
    "vault_crypto",
    "vault_format",
    "vault_storage",
];

/// Package names in `package`'s graph along `edges`, itself included
fn linked_crates(package: &str, edges: &str) -> BTreeSet<String> {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let output = Command::new(env!("CARGO"))
        .args(["tree", "--offline", "--manifest-path"])
        .arg(&manifest)
        .args(["--package", package, "--edges", edges])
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

fn linked(package: &str) -> BTreeSet<String> {
    linked_crates(package, "normal,build")
}

#[test]
fn links_only_vault_ipc_vault_platform_and_the_terminal_stack() {
    let ui = linked("pvault-ui");
    for dep in PVAULT_DEPS.into_iter().chain(UI_STACK) {
        assert!(ui.contains(dep), "pvault-ui does not link {dep}: {ui:?}");
    }
    let allowed: BTreeSet<String> = PVAULT_DEPS
        .into_iter()
        .flat_map(linked)
        .chain(UI_STACK.map(str::to_owned))
        .chain(["pvault-ui".to_owned()])
        .collect();
    let extra: Vec<&String> = ui.difference(&allowed).collect();
    assert!(extra.is_empty(), "pvault-ui links more: {extra:?}");
}

#[test]
fn links_no_key_holding_crate_even_through_dev_or_build_dependencies() {
    // `--edges all` includes dev-dependencies: this is what a plain `cargo tree -p pvault-ui`
    // prints
    let everything = linked_crates("pvault-ui", "all");
    for crate_name in KEY_HOLDING {
        assert!(
            !everything.contains(crate_name),
            "pvault-ui links {crate_name}"
        );
    }
}

#[test]
fn links_no_gui_webview_network_async_or_python_crate() {
    let ui = linked_crates("pvault-ui", "all");
    for forbidden in FORBIDDEN {
        assert!(!ui.contains(forbidden), "pvault-ui links {forbidden}");
    }
}

#[test]
fn sources_use_no_network_api_write_no_file_and_name_no_key_crate() {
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
