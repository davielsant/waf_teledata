# Rule repositories

| Dir | Content | Loaded in production? |
|-----|---------|-----------------------|
| official/ | Pinned OWASP CRS release (checksum-verified, read-only) | Yes |
| custom/ | Human-authored, peer-reviewed SecLang | Yes, once approved |
| generated/ | Learning-engine output | **Never** |
| testing/ | Candidates under replay / shadow evaluation | **Never** |
| approved/ | Approved, awaiting a deployment window | Not until bundled |
| production/ | Materialized from DB `rule_versions` at bundle build. Do not hand-edit. | Yes |

Custom rule ID range: 1,000,000–1,099,999 (custom), 1,100,000–1,199,999 (generated). This avoids collisions with CRS (900,000–999,999).

Phase 6 (ADR-0013): the learning engine writes candidates to the database (`candidate_rules`), never to these directories. An approved candidate becomes a `rule_versions` row. Publication writes the effective version of each rule to the bundle as `rules/sites/<site>/before-crs.conf` (exclusions) or `after-crs.conf` (virtual patches). Publication re-checks every rule against `dataplane/rulelint` before signing.
