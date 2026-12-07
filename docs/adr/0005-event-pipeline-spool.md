# ADR-0005 — Local spool event pipeline

**Status:** Accepted · 2026-12-07

**Decision.** The data plane writes redacted JSON events to a size- and time-rotated local NDJSON spool through a non-blocking buffered channel. If the buffer is full, events are dropped and counted, and requests are never delayed. The `ingestor` tails with checkpoints into partitioned PostgreSQL tables and optional sinks (OpenSearch, syslog, webhook, Wazuh). No message broker in Stage 1.

**Alternatives rejected.** Kafka/NATS (extra infrastructure in Stage 1), direct DB writes from the proxy (couples enforcement to DB availability), Valkey streams on the hot path (couples enforcement to Valkey).

**Consequences.** At-least-once delivery to PostgreSQL (dedup by `request_id` + `rule_id`). Event visibility lag of seconds. Possible event loss under extreme flood, which is measured and alerted.
