---
type: Service
id: https://w3id.org/lmodel/stix/knowledge/workflows/codeql
title: CodeQL (codeql.yml)
description: "The CodeQL workflow, `.github/workflows/codeql.yml`: on a push to main, on every pull request, every Wednesday and by hand, it scans the Python, the JavaScript and TypeScript and the workflows with GitHub's CodeQL, and uploads each finding to code scanning."
genre: reference
resource: .github/workflows/codeql.yml
sources:
  - id: codeql.yml
    resource: .github/workflows/codeql.yml
    title: the header comment, the on key and the job
generated:
  by: process:ktl-librarian
  at: "2026-12-31T13:14:19Z"
status: draft
---

# CodeQL (codeql.yml)

`.github/workflows/codeql.yml` runs on a push to `main`, on every pull request, every Wednesday at 03:41 UTC and by hand. Its one job, `analyze`, scans three languages without building or running them (`build-mode: none`): `actions`, `javascript-typescript` and `python`, and uploads each finding to code scanning under `security-events: write`.[^codeql.yml]

[^codeql.yml]: .github/workflows/codeql.yml, the header comment, the on key and the job
