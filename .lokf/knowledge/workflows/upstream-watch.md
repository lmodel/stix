---
type: Service
id: https://w3id.org/lmodel/stix/knowledge/workflows/upstream-watch
title: Upstream watch (upstream-watch.yaml)
description: "The Upstream watch workflow, `.github/workflows/upstream-watch.yaml`: every Monday it runs `scripts/check_upstream_release.py`, and on a finding opens or updates one issue, closing it once the check passes again."
genre: reference
resource: .github/workflows/upstream-watch.yaml
sources:
  - id: upstream-watch.yaml
    resource: .github/workflows/upstream-watch.yaml
    title: the header comment, the on key and the jobs
  - resource: .github/scripts/report-issue.sh
    title: the issue it opens or updates
generated:
  by: process:ktl-librarian
  at: "2026-12-31T13:14:19Z"
status: draft
---

# Upstream watch (upstream-watch.yaml)

`.github/workflows/upstream-watch.yaml` runs every Monday at 07:00 UTC and by hand. It runs `scripts/check_upstream_release.py`, which compares `upstream/` with OASIS's repository and docs.oasis-open.org. `.github/scripts/report-issue.sh` opens an issue on a finding, or comments on the open one with the same title, and closes that issue once the check passes again; a source that does not answer counts as a finding only when it also did not answer the week before. Its one write scope is `issues: write`.[^upstream-watch.yaml]

[^upstream-watch.yaml]: .github/workflows/upstream-watch.yaml, the header comment, the on key and the jobs
