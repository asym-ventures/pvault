# Conventions
This is pvault's minimal viable convention guide, defining good practises for branch naming, commit message scope and length and merging rules.

# Branching

Branch notation: `<scope>/<#<issue-id> | None>-<intuitive-short-desc>`
## Allowed scopes

| Type | Use for |
|:-----|--------:|
| feat | New functionality |
| fix  | Bug fix |
| refactor | Code restructuring that does not change behaviour |
| perf | performance improvement |
| test | Tests only |
| docs | Documentation only |
| build | Dependencies and build tooling |
| ci | Github actions and pipelines |
| chore | Repo upkeep that does not fit elsewhere |

# Commits

Use allowed scopes defined above.
Notation: <type>: <intuitive-minimal-viable-desc>

# Merging

- All changes reach main through PRs
- Default: squash and merge (PR titles becomes the commit msg, so write in commit format)
- Fallback: use merge commit only for long lived branches, or when PR's commits are deliberately separate steps
- Avoid: rebase merging
- Delete: branch after/during merging
