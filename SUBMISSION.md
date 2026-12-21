# Marketplace submission checklist — Tesseract

Mattermost web Marketplace requirements (docs.mattermost.com/developers/integrate/marketplace-submissions):

- [ ] **Testable link**: GitHub repo `SimoesCTT/tesseract-mattermost-plugin` with release bundle
      `dist/com.simoesctt.tesseract.tar.gz` attached. *(Repo not created yet — Americo to approve push.)*
- [x] **Documentation**: README.md in repo (install, configure, commands, honest scope).
- [ ] **Screenshots**: capture from a live Mattermost after installing the bundle.
      *(Not faked; pending install on Americo's instance.)*
- [ ] **Public issue tracker**: GitHub Issues on the repo above (enabled by default).
- [x] **Icon**: `assets/icon.png` 512×512 (<5 MB) + `assets/icon.svg` for in-product marketplace.
- [ ] **Submission form**: fill the Mattermost marketplace form with the fields below.

## Form fields draft

- **Name**: Tesseract
- **Category**: Security
- **Short description**: Offline SQL injection pattern analysis for pasted SQL and URL query strings. Never fetches URLs.
- **Long description**: Offline injection-pattern triage for incident channels; no scanning, no fetching. Server-only Go plugin; slash command
  `/tesseract`; no external services or telemetry. Source-available licence.
- **Repository / download**: https://github.com/SimoesCTT/tesseract-mattermost-plugin (TBD)
- **Support**: https://github.com/SimoesCTT/tesseract-mattermost-plugin/issues · amexsimoes@gmail.com
- **Maintainer**: A. Simões (SimoesCTT)

## Security notes for reviewers

- Input caps on every command/webhook body; no shell execution anywhere.
- Webhooks (where present) require a shared secret, compared in constant time;
  disabled until an admin sets one. Secrets are never logged.
- No outbound network calls; no URL fetching (no SSRF surface).
- External binaries (where present) run only from admin-configured absolute
  paths, no shell, hard timeout, capped output.
