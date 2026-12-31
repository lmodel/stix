---
type: Service
id: https://w3id.org/lmodel/stix/knowledge/workflows/scorecard
title: Scorecard (scorecard.yml)
description: "The Scorecard workflow, `.github/workflows/scorecard.yml`: on a push to main, every Tuesday and by hand, it runs the OpenSSF Scorecard, publishes the result the README's OpenSSF Scorecard badge shows, and uploads each finding to code scanning."
genre: reference
resource: .github/workflows/scorecard.yml
sources:
  - id: scorecard.yml
    resource: .github/workflows/scorecard.yml
    title: the header comment, the on key and the job
generated:
  by: process:ktl-librarian
  at: "2026-12-31T13:14:19Z"
status: draft
---

# Scorecard (scorecard.yml)

`.github/workflows/scorecard.yml` runs on a push to `main`, every Tuesday at 05:17 UTC and by hand, though a dispatch run goes ahead only on the default branch. Its one job runs the OpenSSF Scorecard and publishes the result, which the README's OpenSSF Scorecard badge shows, then uploads each finding to code scanning under `security-events: write` and `id-token: write`.[^scorecard.yml]

[^scorecard.yml]: .github/workflows/scorecard.yml, the header comment, the on key and the job
