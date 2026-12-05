#!/usr/bin/env bash
# Source this file to activate the portable USB Rust & Cargo environment:
# source /path/to/pvault/scripts/env.sh

# Resolve script directory when sourced in bash or zsh
if [ -n "${BASH_SOURCE[0]:-}" ]; then
    SCRIPT_PATH="${BASH_SOURCE[0]}"
elif [ -n "${ZSH_VERSION:-}" ]; then
    SCRIPT_PATH="${(%):-%x}"
else
    SCRIPT_PATH="$0"
fi

SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_PATH")" && pwd)"
PERSONAL_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

export RUSTUP_HOME="$PERSONAL_ROOT/.rustup"
export CARGO_HOME="$PERSONAL_ROOT/.cargo"

# Prepend toolchain binaries to PATH
if [ -d "$PERSONAL_ROOT/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin" ]; then
    export PATH="$CARGO_HOME/bin:$PERSONAL_ROOT/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin:$PATH"
elif [ -d "$CARGO_HOME/bin" ]; then
    export PATH="$CARGO_HOME/bin:$PATH"
fi

echo "[+] Portable Rust & Cargo environment activated from: $PERSONAL_ROOT"
rustc --version 2>/dev/null || echo "[!] rustc not found in PATH"
cargo --version 2>/dev/null || echo "[!] cargo not found in PATH"
