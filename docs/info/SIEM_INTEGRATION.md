# SIEM Integration

MiragePot can ship every captured session to a SIEM in three formats:
**CEF** (default), **syslog**, or **JSON events** (newline-delimited).

## Quick start

```bash
# .env
MIRAGEPOT_SIEM_ENABLED=true
MIRAGEPOT_SIEM_HOST=siem.example.com
MIRAGEPOT_SIEM_PORT=514
MIRAGEPOT_SIEM_FORMAT=cef
```

At the end of every session, MiragePot sends one event per command plus a
session-summary event. If the SIEM is unreachable the export is skipped —
the session log on disk is unaffected.

## Formats

### CEF (default)

`CEF:0|MiragePot|MiragePot|<version>|<event>|<name>|<severity>|<ext>`

- Event types: `session_start`, `command`, `download`, `http_request`,
  `session_end`, `credentials`, `shell_write`
- Extension keys include `src`, `suser`, `fileHash`, `request`, `act`,
  plus enrichment fields (`deviceCustomString1` = country,
  `deviceCustomString2` = ASN/org) when enrichment ran.
- Severity mapped from threat score: 1–3 Low, 4–6 Medium, 7–10 High.

### syslog

RFC-3164-style message: `<PRI>timestamp host miragepot[pid]: CEF:...`.
Works with rsyslog/syslog-ng forwarders and most SIEM UDP/TCP collectors.

### json-events

One JSON object per line (`.jsonl`). Fields: `timestamp`, `event_type`,
`session_id`, `src_ip`, `username`, `command`, `output`, `threat_score`,
`techniques`, `enrichment`. Best for Elastic Filebeat / Fluent Bit /
Logstash JSON parsing.

## Splunk

**Option A — filebeat on the MiragePot host:**

```yaml
filebeat.inputs:
  - type: log
    paths: ["/opt/miragepot/data/logs/session_*.json"]
    json.keys_under_root: true
```

**Option B — syslog listener:** add a TCP/UDP input on port 514 and parse
`CEF:` messages with Splunk's `cef` sourcetype.

**Option C — pull on demand:** `miragepot sessions export <id> -f json-events`
writes a `.jsonl` file you can `| inputlookup` or index via batch upload.

## Elastic / ELK

Use **Filebeat** with the JSON prospector above, or ship CEF via the
`cef` codec. Recommended ingest pipeline: set `event.dataset: miragepot`,
`observer.product: MiragePot`, `source.ip: src_ip`, and map
`techniques[]` into `mitre.attack.technique` keyword fields for ATT&CK
dashboards.

## Retention & safety

- Session logs contain **plaintext credentials**. Restrict file
  permissions (`chmod 700 data/logs`), encrypt at rest, and scope SIEM
  index access accordingly.
- `MIRAGEPOT_SIEM_TLS=true` wraps the socket in TLS when your collector
  terminates TLS on 6514.
- For high-volume deployments prefer `json-events` + filebeat batching
  over per-event UDP syslog.

## Testing without a SIEM

```bash
# Local listener (logs everything it receives)
nc -u -l 5514   # or: nc -l 5514 for TCP
MIRAGEPOT_SIEM_HOST=127.0.0.1 MIRAGEPOT_SIEM_PORT=5514 \
    MIRAGEPOT_SIEM_ENABLED=true python -m miragepot
```

Then run `miragepot sessions export <id> -f cef` against any captured
session to validate the exact bytes a SIEM would receive.
