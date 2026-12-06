### Github Issue
* Closes #<issue_number>
* **Tracking / Parent:** #<parent_issue_number> <!-- Omit if standalone -->
* **Envelope ID:** `ENV-<NN>`

### Problem
<!-- Concise explanation of the constrained roadmap gap, security boundary, defect addressed or similar. -->

### Changes
<!-- Directly map implementation changes to the related Issue's Acceptance Criteria (AC-1...AC-N) -->
* **AC-1:** <files/symbol change>
* **AC-2:** <constraint/invariant preserved>

### Verification & Evidence
<!-- Report only commands and checks actually run after the final edit.
     One line per command: exact command → result (e.g. `cargo test -p <crate>` → 28 passed, 0 failed).
     No raw test listings or full logs: CI shows them. Paste output only when it is evidence
     the result line can't carry (e.g. a short syscall trace), trimmed to the relevant lines. -->
* Check: `<exact command>` → <result>
* Test / Acceptance (`ACC-*`): `<exact command>` → <passed/failed counts>

### Risks and Rollback
* Scope contained cleanly to `<crate/app/area>` against `main`
