# Contributing

Thanks for contributing! Please open an issue to discuss larger changes before sending a PR.

## Commit and PR conventions

PRs are squash-merged: the **PR title becomes the commit subject on `main`** and the PR
description becomes the commit body. PR titles must follow
[Conventional Commits](https://www.conventionalcommits.org/) — the `PR title` check enforces it.

```
<type>(<optional scope>): <lowercase imperative summary>
```

- **Types:** `feat`, `fix`, `perf`, `refactor`, `docs`, `test`, `build`, `ci`, `chore`, `revert`
- **Scope** (optional): the area touched, lowercase — e.g. `spdx`, `vex`, `api`, `deps`
- **Summary:** lowercase, imperative, no trailing period, whole title ≤ 72 characters.
  Describe the behavior change, not the files touched.
- **Breaking changes:** add `!` after the type/scope (`feat(api)!: remove v1 endpoints`) and
  explain under a `BREAKING CHANGE:` line in the description.
- **Description:** fill in the PR template — why, what changed, how to test, `Fixes #123`.
- **Branches:** `<type>/<short-kebab-description>`, e.g. `fix/spdx-sourceinfo-decode`.
- Commits on a branch are squashed, so their messages are free-form; following the same
  format is still encouraged.

Examples:

```
feat(vex): honor selected ambiguous conflicts during apply
fix(spdx): decode sourceInfo from JSON documents
perf: fetch and index vulnerabilities once for bulk VEX updates
chore(deps): bump urllib3 from 2.7.0 to 2.8.0
ci: harden workflows with zizmor audit
```
