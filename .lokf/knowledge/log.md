# Change Log

## 2026-12-31

* **Changed**: Knowledge Librarian now describes the daily, per-repository-weekday schedule and the six-job pipeline `.github/workflows/knowledge-librarian.yaml` runs since the KTL v0.60.0-v0.80.0 syncs, and the ktl pin it names, v0.59.0, now reads v0.80.0 from `.lokf/pyproject.toml`.
* **Changed**: Knowledge Registrar's weekly run is at 06:17 UTC, not 06:00, since the KTL sync moved every scheduled workflow off the start of the hour.
* **Changed**: Knowledge sync runs each day, not every Monday; the workflow's own header says a daily check lets a release reach the host within a day.
* **Changed**: Knowledge Release now also attaches an evidence table, `evidence-<tag>-stix.tsv`, one row per `generated` record and `verified` event, which a later KTL sync added to `pack`.
* **Changed**: Upstream watch now closes its issue once the check passes, and tolerates one unanswered week before counting it a finding, since `.github/scripts/report-issue.sh` gained both.
* **Changed**: Lint and docs now checks a failed link twice, a minute apart, and warns rather than fails on a raw.githubusercontent.com 503 on the second check.
* **Changed**: `SECURITY.md` now names two release assets, not three; it dropped the Microsoft 365 Copilot skill zip from the count.
* **Changed**: `.github/workflows` now holds eleven workflows, not nine: `codeql.yml` and `scorecard.yml` joined the nine the map already named.
* **Added**: CodeQL (codeql.yml), from `.github/workflows/codeql.yml`, a workflow the map of knowledge sources already covered by path but no concept yet named.
* **Added**: Scorecard (scorecard.yml), from `.github/workflows/scorecard.yml`, a workflow the map of knowledge sources already covered by path but no concept yet named.

## 2026-11-15

* **Changed**: sources and text follow the move of `.github/release` to `.release`.
* **Changed**: The concepts that state the project's Python floor or its test matrix say 3.11, since the project no longer supports Python 3.10.
* **Changed**: The documentation website names the redirects `website/site.toml` holds, since the Hugo site that replaced the Astro one serves the schema's pages at other addresses.
* **Changed**: The concepts that cite the knowledge website describe the Hugo site that replaced the Astro one, set by `website/site.toml`.

## 2026-11-06

* **Changed**: `lokf.yaml` and `stix.yaml` moved into `.lokf/schema/`, where KTL v0.62.0 keeps a sidecar's schema files, and the concepts that name them follow.

## 2026-10-31

* **Changed**: Departures from the JSON schemas says the rules no generated validator checks are STIX's, as `docs/index.md` does.
* **Changed**: Departures from OASIS's JSON schemas says which differences the upstream test lists.
* **Changed**: Examples and counter-examples gives the new counts, the stricter place check and the rules the tests now hold the examples to.
* **Changed**: Departures from OASIS's JSON schemas lists the granular marking, the marking definition's created and the reference targets, and says the tests check every unchecked rule.
* **Changed**: Security policy names the three assets a release carries and what the upstream watch sends and refuses.
* **Prose**: reworded 9 concept bodies in plain English. No fact, link, number or frontmatter changed.
* **Added**: stix LinkML schema, from `src/stix/schema/stix.yaml`.
* **Added**: stix_vocabularies module, from `src/stix/schema/stix_vocabularies.yaml`.
* **Added**: stix_core module, from `src/stix/schema/stix_core.yaml`.
* **Added**: stix_sco module, from `src/stix/schema/stix_sco.yaml`.
* **Added**: stix_sdo module, from `src/stix/schema/stix_sdo.yaml`.
* **Added**: stix_sro module, from `src/stix/schema/stix_sro.yaml`.
* **Added**: Copy of OASIS's STIX 2.1 JSON schemas, from `upstream`.
* **Added**: Examples and counter-examples, from `tests/data`.
* **Added**: Generated artefacts, from `project`.
* **Added**: UCO 1.5.0 term list, from `tests/uco/uco-1.5.0-terms.txt`.
* **Added**: Neighbours' adapt copies, from `tests/neighbours`.
* **Added**: STIX Version 2.1 (OASIS Standard), from <https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html>.
* **Added**: OASIS STIX 2.1 JSON schemas, from <https://github.com/oasis-open/cti-stix2-json-schemas>.
* **Added**: Unified Cyber Ontology (UCO) 1.5.0, from <https://github.com/ucoProject/UCO/releases/tag/1.5.0>.
* **Added**: STIX Domain Object (SDO), from `src/stix/schema/stix_core.yaml`.
* **Added**: STIX Relationship Object (SRO), from `src/stix/schema/stix_sro.yaml`.
* **Added**: STIX Cyber-observable Object (SCO), from `src/stix/schema/stix_sco.yaml`.
* **Added**: STIX bundle, from `src/stix/schema/stix.yaml`.
* **Added**: Open vocabulary, from `src/stix/schema/stix_vocabularies.yaml`.
* **Added**: STIX identifier, from `src/stix/schema/stix_core.yaml`.
* **Added**: Marking definition, from `src/stix/schema/stix_core.yaml`.
* **Added**: Extension, from `src/stix/schema/stix_sco.yaml`.
* **Added**: Closed classes and custom content, from `src/stix/schema/stix.yaml`.
* **Added**: Scope, influences and mappings, from `README.md`.
* **Added**: Element names and shared keys, from `tests/test_schema_rules.py`.
* **Added**: Departures from OASIS's JSON schemas, from `docs/about.md`.
* **Added**: Regenerate and test, from `justfile`.
* **Added**: Validate STIX data, from `docs/index.md`.
* **Added**: Update the upstream pins, from `scripts/check_upstream_release.py`.
* **Added**: Extend the schema with custom properties, from `docs/index.md`.
* **Added**: Release, from `.releaserc.json`.
* **Added**: Security policy, from `SECURITY.md`.
* **Added**: Licence and attribution, from `NOTICE`.
* **Added**: AI covenant, from `AI_COVENANT.md`.
* **Added**: Documentation website, from `website/site.config.mjs`.
* **Added**: Build and test (main.yaml), from `.github/workflows/main.yaml`.
* **Added**: Lint and docs (lint-and-docs.yaml), from `.github/workflows/lint-and-docs.yaml`.
* **Added**: Upstream watch (upstream-watch.yaml), from `.github/workflows/upstream-watch.yaml`.
* **Added**: Semantic release (semantic-release.yml), from `.github/workflows/semantic-release.yml`.
* **Added**: Knowledge Librarian (knowledge-librarian.yaml), from `.github/workflows/knowledge-librarian.yaml`.
* **Added**: Knowledge Registrar (knowledge-registrar.yaml), from `.github/workflows/knowledge-registrar.yaml`.
* **Added**: Knowledge Release (knowledge-release.yaml), from `.github/workflows/knowledge-release.yaml`.
* **Added**: Knowledge sync (knowledge-sync.yaml), from `.github/workflows/knowledge-sync.yaml`.
* **Added**: Knowledge website (knowledge-website.yaml), from `.github/workflows/knowledge-website.yaml`.
* **Added**: Knowledge sources, from the repository's paths.
* **Removal**: the sidecar's placeholder service, which real concepts now replace.
* **Initialization**: Scaffolded the LOKF bundle for stix with placeholder
  services. Real concepts to follow.
