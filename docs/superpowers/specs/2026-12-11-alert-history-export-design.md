# Alert history and export (short design, 2026-12-11)

**Why.** The dashboard forgets every alert when the server restarts, and a security team cannot take the alerts into its own tools. Both came up as the most useful last-week feature (option B).

**Goals.**
- Alerts survive a server restart and the dashboard shows them again.
- An analyst can download the alerts as JSON Lines (what Filebeat/Wazuh-style shippers ingest) or CSV.

**Non-goals.** Syslog or network forwarding (one event per second per attacked host would flood it; the JSON Lines file covers integration). Search UI, retention policy, authentication.

**Anti-goals.** Slowing the detector; adding a dependency (stdlib `sqlite3` only); changing the §7.3 payload.

**Approaches considered.**
1. *SQLite history + export endpoint* (chosen): one store serves restart, export and backfill.
2. Append-only JSON Lines file: simplest export, but restart reload and filtered export mean re-parsing the whole file.
3. Syslog forwarding: real SIEM path, but noisy per-second events and nothing to show without a collector in the demo.

**Design.**
- `--history PATH` (optional; off = today's in-memory behaviour). Table `alerts(window_start_iso, dst_ip, timestamp_iso, payload)`, primary key `(window_start_iso, dst_ip)`: one event per destination window, so a replayed capture is stored once and `event_id` (whose counter restarts with the process) is not the key. `INSERT OR IGNORE`.
- On start, the newest 1,000 rows refill the ring buffer, so `/api/v1/alerts` and the dashboard show them.
- `GET /api/v1/alerts/export?format=jsonl|csv&since=<ISO>`: from SQLite when enabled, else from the ring. Served as an attachment. CSV holds the flat fields plus the top suspect.
- Dashboard: a "Download" link in the Attacks panel header (JSON Lines).
- Demo compose: history on a path in the mounted `data/raw/demo` folder.
