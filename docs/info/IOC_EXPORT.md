# IOC Export (MISP / OpenCTI)

`miragepot/ioc_export.py` extracts indicators of compromise from every
captured session and renders them for threat-intelligence platforms.

## CLI

```bash
# MISP-compatible JSON event (default)
miragepot ioc export > miragepot-event.json
miragepot ioc export -o event.json

# Flat CSV for spreadsheets / TIP bulk import
miragepot ioc export -f csv > iocs.csv
```

## Indicators extracted

| Type | Source | MISP type |
|---|---|---|
| Attacker IPv4/IPv6 | session `src_ip` | `ip-src` |
| Attacker username | session `username` | `email-src`-style attribute (`attacker-username` comment) |
| Commands | session command list | `comment` attributes grouped under `miragepot-command` |
| URLs/domains | `http_request` events | `url` |
| File hashes (md5/sha1/sha256) | commands & downloads | `md5`/`sha1`/`sha256` |

The MISP output is a single-event JSON document (`Event` object) that can
be imported via **MISP → Add Event → Upload JSON** or pushed through the
MISP REST API (`/events/add`, `restSearch` not required).

## OpenCTI

The CSV/JSON output maps cleanly onto OpenCTI indicators:

| MiragePot field | OpenCTI field |
|---|---|
| `type=ip` | `pattern_type: ipv4-addr` / `ipv6-addr`, `pattern: [ipv4-addr:value = 'x']` |
| `type=url` | `pattern_type: url`, stix pattern `url:value = '...'` |
| `type=sha256` | `pattern_type: stix-file`, observable `artifact:hashes.'SHA-256'` |

A small STIX 2.1 bundle wrapper is planned; today the MISP JSON is the
canonical machine-readable format and CSV covers manual TIP ingestion.

## Automation example (cron)

```bash
# Every hour: regenerate and push to MISP
0 * * * * cd /opt/miragepot && miragepot ioc export -o /tmp/mp-event.json \
  && curl -sk -X POST -H "Authorization: $MISP_KEY" -H "Content-Type: application/json" \
     --data-binary @/tmp/mp-event.json https://misp.local/events/add
```

## Notes

- IOCs are derived **only** from attacker-side artefacts — nothing the
  honeypot itself generated is emitted.
- Run `miragepot actors list --save` first if you want actor clusters
  embedded as MISP `Galaxy`-style metadata in a future revision.
