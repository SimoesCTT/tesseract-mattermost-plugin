# Tesseract for Mattermost

Offline SQL injection pattern analysis for pasted SQL and URL query strings. Never fetches URLs.

Server-only plugin (Go). No webapp bundle, no external services, no telemetry.

## Install

1. Download `com.simoesctt.tesseract.tar.gz` from the GitHub release (or build it: `make bundle`).
2. In Mattermost: **System Console → Plugins → Plugin Management → Upload Plugin**
   (plugin uploads must be enabled), then **Enable**.
3. Configure under **System Console → Plugins → Tesseract**.
4. Add the `@tesseract-bot` bot to any channel it should post in.

Requires Mattermost server 9.0+ (linux-amd64 / linux-arm64 bundles included).

## Commands

- `/tesseract analyze <SQL or URL query string>` — analyse offline, findings posted in-channel.
- `/tesseract help` — usage.

## What it checks

Tautologies (`OR 1=1`), `UNION SELECT`, `information_schema`, time-delay
functions (`SLEEP`, `BENCHMARK`, `WAITFOR DELAY`), stacked queries, comment
truncation, `xp_cmdshell`, `LOAD_FILE`, `INTO OUTFILE`, error-based extraction
(`EXTRACTVALUE`/`UPDATEXML`), boolean-blind `SUBSTRING` probes, hex literals,
double URL-encoding, and quote imbalance. Input is URL-decoded repeatedly so
encoded payloads cannot hide.

## Safety

The plugin **never fetches a URL** and never connects to a database. Analysis
is pure pattern matching on the pasted text, so it cannot be used as an SSRF
or scanning tool. It is a triage aid, not proof of exploitability: a finding
means "this looks like injection syntax", and a clean result does not prove a
query is safe. Parameterised queries remain the fix.

## Original package

This plugin is offline in-chat triage. The original full product is
[Tesseract CTT](https://github.com/SimoesCTT/Tesseract-CTT-Rust) — evidence-driven
SQL-injection verification for authorised targets. Ready-to-use Linux build:
[Buy on Payhip](https://payhip.com/b/25RIu).

## Build from source

```
make test     # go vet + unit tests
make bundle   # dist/com.simoesctt.tesseract.tar.gz
```

## Licence

Source-Available Licence 1.0 (see LICENSE). Individual and organisational use
inside Mattermost is permitted; Linux distributions may not package or
redistribute it without prior written permission.

## Support

Issues: https://github.com/SimoesCTT/tesseract-mattermost-plugin/issues · amexsimoes@gmail.com
