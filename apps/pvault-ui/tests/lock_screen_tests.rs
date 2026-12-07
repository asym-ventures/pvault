//! AC-2: the lock screen. While pvaultd reports host memory as insufficient or unverifiable a
//! banner shows and unlocking is disabled, with no unlock sent (`REL-SAFE-001`); unlocking shows
//! "Decrypting..." and nothing else (`FR-AUTH-003`); every refusal of the credentials reads the
//! same (`FR-AUTH-004`); and nothing from the vault exists in the UI while locked
//! (`ACC-STATE-01`). A missing vault is offered for creation, and a keyfile beside the vault is
//! warned about (`OD-SEC-04`, ADR-0007)
//!
//! Each test drives the app against a fake pvaultd over a real Unix stream and renders it
//! into memory

mod common;

use std::fs;
use std::path::PathBuf;

use common::{ram_backed_or_skip, FakeState, Harness, MARKER, PASSPHRASE};
use pvault_ui::app::STATUS_REFRESH_TICKS;
use pvault_ui::render::MASK;
use pvault_ui::{AuthMode, Flow, FormField, Key, Notice, Screen, Warning};
use vault_ipc::{ErrorKind, MemoryState, VaultState};

fn with_memory(memory: MemoryState) -> Harness {
    let mut state = FakeState::locked();
    state.memory = memory;
    Harness::new(state)
}

/// Every non-blank row of the frame
fn drawn_rows(h: &mut Harness) -> Vec<String> {
    let frame = h.render();
    (0..frame.height())
        .map(|y| frame.row_text(y))
        .filter(|row| !row.is_empty())
        .collect()
}

#[test]
fn short_memory_shows_a_banner_and_disables_unlock() {
    for (memory, reason) in [
        (MemoryState::Insufficient, ErrorKind::InsufficientMemory),
        (MemoryState::Unverifiable, ErrorKind::MemoryUnverifiable),
    ] {
        let mut h = with_memory(memory);
        assert!(!h.lock_screen().can_execute());
        let frame = h.render();
        assert!(
            frame.contains(&reason.to_string()),
            "no banner for {memory:?}"
        );
        assert!(frame.contains("[Unlock unavailable]"));

        h.requests();
        h.type_text(PASSPHRASE);
        h.press(Key::Enter);
        assert!(!h.app.is_pending());
        // Only a status refresh: no unlock is sent while memory is short
        assert_eq!(h.requests(), ["Status"]);
        assert_eq!(h.lock_screen().notice(), Some(Notice::MemoryBlocked));
        assert!(h.render().contains(&Notice::MemoryBlocked.to_string()));
    }
}

#[test]
fn unlock_comes_back_once_memory_is_free_again() {
    let mut h = with_memory(MemoryState::Insufficient);
    h.daemon.state().memory = MemoryState::Sufficient;
    for _ in 1..STATUS_REFRESH_TICKS {
        h.app.tick();
        assert!(!h.lock_screen().can_execute());
    }
    h.requests();
    h.app.tick();
    assert_eq!(h.requests(), ["Status"]);
    assert!(h.lock_screen().can_execute());
    let frame = h.render();
    assert!(!frame.contains("unavailable"));
    assert!(!frame.contains(&ErrorKind::InsufficientMemory.to_string()));

    // Enter on a disabled unlock refreshes at once, without waiting for the tick
    let mut h = with_memory(MemoryState::Unverifiable);
    h.daemon.state().memory = MemoryState::Sufficient;
    h.type_text(PASSPHRASE);
    h.press(Key::Enter);
    assert!(!h.app.is_pending());
    assert!(h.lock_screen().can_execute());
    h.submit();
    assert!(h.app.holds_vault_data());
}

#[test]
fn memory_refused_during_unlock_shows_its_reason_and_the_banner() {
    let mut h = Harness::new(FakeState::locked());
    // Memory shrank after the lock screen last looked
    h.daemon.state().memory = MemoryState::Insufficient;
    h.type_text(PASSPHRASE);
    h.submit();
    let lock = h.lock_screen();
    assert_eq!(
        lock.notice(),
        Some(Notice::Refused(ErrorKind::InsufficientMemory))
    );
    assert!(!lock.can_execute());
    assert!(h.render().contains("[Unlock unavailable]"));
}

#[test]
fn unlocking_shows_decrypting_and_nothing_else() {
    let mut h = Harness::new(FakeState::locked());
    h.type_text(PASSPHRASE);
    h.press(Key::Enter);
    assert!(h.app.is_pending());
    // No parameters, sizes, algorithms or counts: the name, the state and the one status line
    let rows = drawn_rows(&mut h);
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(rows[0].starts_with(" pvault") && rows[0].ends_with("Locked"));
    assert_eq!(rows[1].trim(), "Decrypting...");

    // Input is ignored until the daemon answers
    h.requests();
    for key in [
        Key::Char('x'),
        Key::Esc,
        Key::Ctrl('l'),
        Key::Enter,
        Key::Down,
    ] {
        assert_eq!(h.press(key), Flow::Continue);
    }
    assert!(h.app.is_pending());
    assert!(h.requests().is_empty());

    assert_eq!(h.app.complete(None), Flow::Continue);
    assert!(h.app.holds_vault_data());
    assert_eq!(
        h.requests(),
        ["Unlock { .. }", "ListCatalog", "IdleRemaining"]
    );
}

#[test]
fn every_refused_credential_reads_the_same() {
    let keyfile = PathBuf::from("/media/key-drive/vault.key");
    let attempts: [(&str, Option<&str>); 3] = [
        ("wrong passphrase", Some("/media/key-drive/vault.key")),
        (PASSPHRASE, Some("/media/key-drive/other.key")),
        (PASSPHRASE, None),
    ];
    let mut notices = Vec::new();
    for (passphrase, typed_keyfile) in attempts {
        let mut state = FakeState::locked();
        state.keyfile = Some(keyfile.clone());
        let mut h = Harness::new(state);
        h.type_text(passphrase);
        if let Some(path) = typed_keyfile {
            h.press(Key::Tab);
            h.type_text(path);
        }
        h.submit();
        let lock = h.lock_screen();
        assert_eq!(
            lock.notice(),
            Some(Notice::Refused(ErrorKind::AuthenticationFailed))
        );
        // The form was wiped with the attempt, and nothing from the vault arrived
        assert!(lock.field(FormField::Passphrase).is_empty());
        assert!(lock.field(FormField::Keyfile).is_empty());
        assert!(!h.app.holds_vault_data());
        notices.push(drawn_rows(&mut h));
    }
    assert!(notices.windows(2).all(|pair| pair[0] == pair[1]));
    let generic = ErrorKind::AuthenticationFailed.to_string();
    assert!(notices[0].iter().any(|row| row.trim() == generic));

    // The right pair opens the vault
    let mut state = FakeState::locked();
    state.keyfile = Some(keyfile);
    let mut h = Harness::new(state);
    h.type_text(PASSPHRASE);
    h.press(Key::Tab);
    h.type_text("/media/key-drive/vault.key");
    h.submit();
    assert!(h.app.holds_vault_data());
}

#[test]
fn nothing_from_the_vault_exists_while_locked() {
    let mut h = Harness::new(FakeState::locked());
    assert!(!h.app.holds_vault_data());
    assert!(!h.render().contains(MARKER));

    // The passphrase is only ever drawn as bullets
    h.type_text(PASSPHRASE);
    let frame = h.render();
    assert!(!frame.contains(MARKER));
    assert!(frame.contains(&"•".repeat(PASSPHRASE.chars().count())));
    h.press(Key::Esc);
    assert!(h.lock_screen().field(FormField::Passphrase).is_empty());

    h.unlock();
    assert!(h.render().contains(MARKER));
    h.press(Key::Ctrl('l'));
    assert!(!h.app.holds_vault_data());
    assert!(matches!(h.app.screen(), Screen::Locked(_)));
    assert!(!h.render().contains(MARKER));
    assert!(!h.render().contains(MASK));
    assert!(h.lock_screen().field(FormField::Passphrase).is_empty());
}

#[test]
fn a_missing_vault_is_created_with_a_confirmed_passphrase() {
    let mut h = Harness::new(FakeState::missing());
    let lock = h.lock_screen();
    assert_eq!(lock.mode(), AuthMode::Create);
    assert_eq!(
        lock.fields(),
        [
            FormField::Passphrase,
            FormField::Confirm,
            FormField::Keyfile
        ]
    );
    let frame = h.render();
    assert!(frame.contains("No vault yet: create one"));
    assert!(frame.contains(" Create vault "));

    // Two different passphrases: nothing is sent, both are wiped
    h.requests();
    h.type_text(PASSPHRASE);
    h.press(Key::Tab);
    h.type_text("a different one");
    h.press(Key::Enter);
    assert!(!h.app.is_pending());
    assert!(h.requests().is_empty());
    let lock = h.lock_screen();
    assert_eq!(lock.notice(), Some(Notice::PassphrasesDiffer));
    assert!(lock.field(FormField::Passphrase).is_empty());
    assert!(lock.field(FormField::Confirm).is_empty());
    assert_eq!(lock.focus(), FormField::Passphrase);

    // An empty passphrase is refused the same way
    h.press(Key::Enter);
    assert_eq!(h.lock_screen().notice(), Some(Notice::PassphraseRequired));

    h.type_text(PASSPHRASE);
    h.press(Key::Tab);
    h.type_text(PASSPHRASE);
    h.press(Key::Enter);
    assert!(h.render().contains("Creating the vault..."));
    assert_eq!(h.app.complete(None), Flow::Continue);
    assert!(h.app.holds_vault_data());
    assert_eq!(h.daemon.state().vault, VaultState::Unlocked);
    assert!(h.render().contains("The vault has no records"));

    // Once locked, the existing vault is unlocked, not created again
    h.press(Key::Ctrl('l'));
    assert_eq!(h.lock_screen().mode(), AuthMode::Unlock);
    h.unlock();
}

#[test]
fn the_keyfile_is_sent_as_an_absolute_path() {
    // `cargo test` runs in the package directory, which holds Cargo.toml
    let cwd = std::env::current_dir().unwrap();
    let keyfile = cwd.join("Cargo.toml");
    let mut state = FakeState::locked();
    state.keyfile = Some(keyfile.clone());
    let mut h = Harness::new(state);
    h.type_text(PASSPHRASE);
    h.press(Key::Tab);
    h.type_text("Cargo.toml");
    let frame = h.render();
    assert!(frame.contains("Cargo.toml"));
    h.submit();
    assert!(h.app.holds_vault_data());
    assert_eq!(h.daemon.state().last_keyfile, Some(keyfile));
}

#[test]
fn a_keyfile_beside_the_vault_is_warned_about_but_not_refused() {
    let Some(vault) =
        ram_backed_or_skip("a_keyfile_beside_the_vault_is_warned_about_but_not_refused")
    else {
        return;
    };
    let keyfile = vault.join("vault.key");
    fs::write(&keyfile, [7u8; 32]).unwrap();
    let mut state = FakeState::locked();
    state.keyfile = Some(keyfile.clone());
    let mut h = Harness::with_vault_dir(state, Some(vault.path().to_owned()));
    h.type_text(PASSPHRASE);
    h.press(Key::Tab);
    h.type_text(keyfile.to_str().unwrap());
    h.submit();
    assert!(h.app.holds_vault_data());
    assert_eq!(h.view().warning(), Some(Warning::KeyfileBesideVault));
    assert!(h
        .render()
        .contains(&Warning::KeyfileBesideVault.to_string()));

    // A keyfile on another filesystem (the package directory, not /dev/shm) is not warned about
    let elsewhere = std::env::current_dir().unwrap().join("Cargo.toml");
    let mut state = FakeState::locked();
    state.keyfile = Some(elsewhere.clone());
    let mut h = Harness::with_vault_dir(state, Some(vault.path().to_owned()));
    h.type_text(PASSPHRASE);
    h.press(Key::Tab);
    h.type_text(elsewhere.to_str().unwrap());
    h.submit();
    assert!(h.app.holds_vault_data());
    assert_eq!(h.view().warning(), None);
}

#[test]
fn tab_esc_and_backspace_edit_the_form() {
    let mut h = Harness::new(FakeState::locked());
    assert_eq!(
        h.lock_screen().fields(),
        [FormField::Passphrase, FormField::Keyfile]
    );
    h.type_text("ab");
    h.press(Key::Backspace);
    assert_eq!(h.lock_screen().field(FormField::Passphrase).len(), 1);
    h.press(Key::Tab);
    assert_eq!(h.lock_screen().focus(), FormField::Keyfile);
    h.type_text("/k");
    h.press(Key::Tab);
    assert_eq!(h.lock_screen().focus(), FormField::Passphrase);
    h.press(Key::BackTab);
    assert_eq!(h.lock_screen().focus(), FormField::Keyfile);
    h.press(Key::Esc);
    let lock = h.lock_screen();
    assert!(lock.field(FormField::Passphrase).is_empty());
    assert!(lock.field(FormField::Keyfile).is_empty());
    assert_eq!(lock.focus(), FormField::Passphrase);
    // Nothing on the lock screen talks to the daemon
    assert_eq!(h.requests(), ["Status"]);
}
