---
type: Service
id: https://w3id.org/lmodel/stix/knowledge/workflows/knowledge-librarian
title: Knowledge Librarian (knowledge-librarian.yaml)
description: "The Knowledge Librarian workflow, `.github/workflows/knowledge-librarian.yaml`: a scheduled run goes ahead on the repository's own weekday, running the ktl-librarian skill at the pin `.lokf/pyproject.toml` holds, with no write token, and opens a pull request with what changed; inert until `KNOWLEDGE_LIBRARIAN_ENABLED` is `true`."
genre: reference
resource: .github/workflows/knowledge-librarian.yaml
sources:
  - id: knowledge-librarian.yaml
    resource: .github/workflows/knowledge-librarian.yaml
    title: the header comment, the on key and the jobs
  - id: pyproject.toml
    resource: .lokf/pyproject.toml
    title: the ktl pin
generated:
  by: process:ktl-librarian
  at: "2026-12-31T13:14:19Z"
status: draft
---

# Knowledge Librarian (knowledge-librarian.yaml)

`.github/workflows/knowledge-librarian.yaml` runs daily, and by hand, but a scheduled run goes ahead only on the one weekday `KNOWLEDGE_LIBRARIAN_DAY` names, or else the one the repository's numeric ID picks; it is inert until `KNOWLEDGE_LIBRARIAN_ENABLED` is `true`. Six jobs run with least privilege. `refresh` installs the ktl-librarian skill at the pin `.lokf/pyproject.toml` holds, now v0.80.0, and runs an agent in a job with no write token.[^pyproject.toml] `apply`, also with no write token, applies the agent's patch to the bundle alone on a clean checkout. `publish` alone holds a write token: it pushes the branch and opens a pull request for a person to review. `record` and `keep` write the run's record to the `knowledge-run-records` branch.[^knowledge-librarian.yaml]

[^knowledge-librarian.yaml]: .github/workflows/knowledge-librarian.yaml, the header comment, the on key and the jobs
[^pyproject.toml]: .lokf/pyproject.toml, the ktl pin
