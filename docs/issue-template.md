# Task Envelope: ENV-<NN> - <Short Imperative Title>

- **Repository:** `asym-ventures/pvault`
- **Project:** `asym-ventures` / `pvault` (`#1`) 
- **Assignedd:** `jukkajo` 
- **Constrained Area:** `<crate / app / directory>`
- **Blocked By:** `<ENV-* | None>`
- **PRD / ADR ACC Traceability:** `<FR-* / SEC-* / REL-* / PORT-* / ADR-* / ACC-*-*>`

### Objective & Constrained Scope
<!-- 2–4 sentences describing the single constrained roadmap area this envelope completes. -->

### Mandatory Pre-Read & Stash Context
- Authoritative specs: `docs/product/prd.md`, `docs/architecture/threat-model.md`, `docs/architecture/adr/adr-0001..0006`, `docs/workflow-conventions.md`
- Stash / existing scaffold to inspect (if applicable): `<stash@{0} paths via git checkout stash@{0} -- <path> | None; NEVER read/stage keys/>`

### Allowed Scope vs. Excluded Scope
- **Allowed:** `<exact crate/app/docs paths>`
- **Excluded:** All other workspace crates/apps, browser/webview/HTTP stacks, Python artifacts, `keys/`, `.env*`.

### Acceptance Criteria
- **AC-1:** `<concrete observable behavior / API contract>`
- **AC-2:** `<security/storage/isolation invariant>`
- **AC-3:** `<unit / integration / fault-injection test coverage>`

### Security & Architecture Invariants
- Zero network activity (`SEC-OFFLINE-001`, `INV-04`); zero browser/webview/HTTP/Python (`FR-UI-001`).
- Crate dependency rules enforced (`ADR-0003`: `vault-crypto` pure; `pvault-ui` isolated from `vault-crypto`/`vault-format`/`vault-storage`/`vault-core`).
- Zero plaintext secrets in logs or on disk (`SEC-AUDIT-001`, `INV-01`).

### Verification Commands
```bash
cargo check -p <crate_or_app>
cargo clippy -p <crate_or_app> --all-targets -- -D warnings
cargo test -p <crate_or_app>
```

### Branch, Commit & PR Conventions
- **Branch:** `<type>/<issue_number>-<slug>` (branched from up-to-date `main`)
- **Commit & PR Title:** `<type>(<scope>): [#<issue_number>] <short imperative summary>`
- **PR Body:** Auto-populated from `docs/pull_request_template.md`; must include `Closes #<issue_number>`.

### Definition of Done (DoD)
- [ ] All `AC-1..N` implemented strictly within Allowed Scope (zero out-of-scope edits).
- [ ] `cargo check`, `cargo clippy -- -D warnings`, and `cargo test` pass after final edit with observed output logged in PR.
- [ ] Security invariants (`ADR-0001`–`0006`, zero secrets/PII/`keys/`, zero browser/Python) verified.
- [ ] PR opened against `main` using `docs/pull_request_template.md` with compliant plain-text title and `Closes #<issue_number>`.
- [ ] Linked issue moved to Done on `asym-ventures` Project `pvault` (`#1`) upon merge to `main`.
