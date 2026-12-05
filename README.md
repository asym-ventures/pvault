
# pvault

> Secure, portable, and partitioned credential storage vault.

## Overview

`pvault` is an offline-first, tamper-resistant vault designed for securely storing and managing sensitive credentials and keys.

## Status
[![Status](https://img.shields.io/badge/status-active--development-orange.svg)](#status)

> [!WARNING]
> **Active MVP Development:** This project is in active pre-1.0 development. APIs, storage schemas, and interfaces are subject to change.

---

## Repository Structure

```text
.
├── apps/               # Entrypoint binaries / CLI interfaces
├── crates/             # Reusable core libraries (crypto, storage, engine)
├── docs/               # Specifications and architectural decisions
│   ├── architecture/   # System design, ADRs & threat models
│   └── product/        # PRDs and roadmap
├── integrations/       # External services or hardware adapters
├── scripts/            # Tooling and local automation
└── tests/              # End-to-end and integration test suites
```

## Prerequisites

- **Rust**: Stable toolchain (`rustup update stable`)
- **Cargo**: Stantard cargo tooling

## USB Portability (Optional)

To hold and build the project purely on an encrypted external partition with zero host installation, configure the environment as follows:

### Allow partition execute binaries
By default, removable drives are frequently mounted with the `noexec` flag, which prevents running `cargo` and compiled binaries.

Ensure the mount options include `exec`:
```bash
sudo mount -o remount,exec /mnt/usb
```

### Installing Rust and Cargo directly on the drive:
To keep the toolchain self-contained on the USB storage without polluting the host's `~/.cargo` or `~/.rustup`, redirect the root environment variables before running the standard `rustup` installer:

```bash
# Define target directories on the USB drive
export RUSTUP_HOME=/mnt/usb/personal/.rustup
export CARGO_HOME=/mnt/usb/personal/.cargo

# Install rustup directly into the USB mount without touching host dotfiles
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- --no-modify-path -y

# Verify the toolchain binaries were installed to the drive
ls -la /mnt/usb/personal/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/
```

### Dynamic activation script
Because the USB mount path might change across machines (e.g., `/mnt/usb`, `/media/user/DRIVE`), use the activation helper script located in `scripts/env.sh`:

```bash
source scripts/env.sh
```

This dynamically locates the USB root, exports `RUSTUP_HOME` and `CARGO_HOME`, and prepends the toolchain binaries to your `$PATH`.

### Usage on the host machine
Whenever the encrypted drive is attached and unlocked on any Linux host:

1. Mount the container with `exec` permissions:
   ```bash
   sudo mount -o remount,exec /mnt/usb
   ```
2. Navigate to the project and source the environment:
   ```bash
   cd /mnt/usb/personal/pvault
   source scripts/env.sh
   ```
3. Build and test normally using the drive's isolated toolchain:
   ```bash
   cargo build
   cargo test
   ```


## Quick Start

### Build

```bash
cargo build
```

### Run tests

```bash
cargo test
```
