# OSINT-Check

Investigate suspicious emails, links and files in a self-hosted web app. Compare threat intelligence sources side by side and see how conflicting results affect the verdict.

[**Try the interactive demo**](https://osint-check.netlify.app/) · [**Install with Docker Compose**](INSTALL.md) · [Update](INSTALL.md#updating-to-a-new-version) · [Releases](https://github.com/security0ps/OSINT-Check/releases)

![File check: two local files are hashed in the browser; one hash is flagged as malicious by several sources, the other has no findings (example data)](docs/images/screenshot-files.png)

## What you can check

- **Emails** — Drop an `.eml` file to review sender authentication, misleading links and attachment hashes. Choose which full URLs to check.
- **Files** — Calculate SHA-256 hashes in your browser and look up existing reports without uploading the files.
- **Indicators** — Check up to 100 URLs, domains, IP addresses or hashes at once, including defanged values.
- **Internal data** — Match indicators against your own lists, including [MISP exports](#own-lists-eg-misp-exports).

The interface supports English and German. Export results as CSV, JSON, a Markdown report or a printable PDF report.

## How to read a verdict

Three hits from abuse.ch services count as **one vote**. A malicious verdict with high confidence requires at least two independent sources and no conflicting evidence. **No finding** means the responding sources found no relevant match. It does not establish that the indicator is safe.

[Try different combinations in the verdict simulator](https://osint-check.netlify.app/#verdict) · [See the assessment rules](#assessment)

## Community and license

OSINT-Check is a free, source-available community project maintained by **security0ps**. Individuals and organizations can run it internally, modify it and share free forks under the [OSINT-Check Community License v1.0](LICENSE).

**You can charge for your work.** For example, an analyst can investigate a client's incident and bill for the analysis and report. You may also charge for installation, training and support. Selling the software, bundling it into a paid product or charging customers for access to a hosted instance or API is prohibited. [Third-party licenses and provider terms](THIRD_PARTY_NOTICES.md) apply separately.

Development uses Claude by Anthropic and Codex by OpenAI for implementation, review, documentation and testing. This is an independent project with no affiliation with or endorsement by either company.

[Contribute](CONTRIBUTING.md) · [Report a security issue privately](SECURITY.md) · [Read the full license](LICENSE)

## Before your first check

1. Follow the [installation guide](INSTALL.md) to set up Docker Compose, Caddy and your team password. Restrict access to your network or VPN.
2. Review [provider terms and quotas](#licenses-of-the-free-plans) before using the tool at work. Add API keys under **Sources**.
3. Configure `internal_domains` and review [what leaves your network](#what-goes-where). Look-alike domains from other scripts are not treated as internal. Do not rely on filtering alone to protect confidential URLs.

**Files and emails follow different paths.** Standalone files stay in the browser. The full `.eml` goes to your own server for in-memory analysis. External providers can receive extracted indicators. Sender verification also uses DNS by default.

## Sources

| Purpose | Sources |
|---|---|
| Reputation and threat intelligence | VirusTotal, AbuseIPDB, urlscan.io, AlienVault OTX |
| Malware and botnet indicators | URLhaus, MalwareBazaar, ThreatFox, Feodo Tracker |
| Known file hashes and domain age | CIRCL hashlookup, RDAP |
| Your own intelligence | Local lists such as MISP exports |

The sources used for each check depend on the indicator type and your configuration.

<details>
<summary>Source status and connection test</summary>

**Sources** shows a status for every source, always as text and colour: Operational (green); Rate limited, Timeout, Service error or Stale (yellow); Authentication failed, Connection failed, TLS certificate error, DNS resolution failed or Invalid response (red); Not configured, Not tested or Disabled (grey). Below it you see the cause, the time of the last request and of the last success, and the requests used today against the daily limit.

- The status comes only from real answers of the service. Results from the one-hour cache do not count. It is kept in memory, is marked as stale after 30 minutes and starts again after a restart or a key change.
- Own lists and the Feodo Tracker show their last download. RDAP shows the IANA directory and every registry server separately.
- The cause tells an invalid key (HTTP 401) from missing permissions (HTTP 403), and also identifies rate limits, untrusted TLS certificates, DNS failures, proxy errors, timeouts, unreachable services and malformed answers. Messages name only the service's host name, never a proxy address, path or key. Certificate verification is never switched off; with HTTPS inspection, mount the company CA as described under [Operation](#operation).
- **Test connection** sends one request with a fixed test value, never one of your values. It counts against the source's limits and quota, never runs twice at the same time and is not retried. If the daily limit is reached, the test is not run and the interface says so. For own lists and the Feodo Tracker, the test downloads the list again; for RDAP, it loads the IANA directory.

</details>

## Licenses of the free plans

Check each provider's current terms before deployment. The following summary dates from November 2026.

<details>
<summary>View free plan limits, key requirements and business use restrictions</summary>

| Service | Key | Free limit | Use in a company |
|---|---|---|---|
| VirusTotal | yes | 4/minute, 500/day | Public API not for commercial products or business workflows that do not contribute new files |
| AbuseIPDB | yes | 1,000 checks/day | Free plan for non-commercial use only, a paid plan is required |
| urlscan.io | yes | per account, see API quotas | Commercial use requires written permission according to the terms |
| URLhaus, MalwareBazaar, ThreatFox | yes, one shared abuse.ch key | fair use | Free for non-profit use, companies may need a subscription via Spamhaus |
| AlienVault OTX | yes | no fixed limits found | Free for non-commercial use according to the EULA |
| CIRCL hashlookup | no | no fixed limits found | Check the terms before use |
| Feodo Tracker | no | download, cached for 1 h | CC0, free to use |
| Domain age (RDAP) | no | 30/minute, registry directory cached for 24 h | Public registration data directly from the registry |

The tool does not enforce licenses. Enter paid limits under `limits` in `config.json` and disable individual services with `disabled_sources`. Using several free accounts to get around limits is prohibited by VirusTotal and AbuseIPDB.

</details>

## Installation with Docker Compose

[First installation](INSTALL.md) · [Updating to a new version](INSTALL.md#updating-to-a-new-version) · [Updating with local changes](INSTALL.md#updating-with-own-changes) · [Backup and restore](INSTALL.md#backup-and-restore)

The commands below assume a root-owned installation in `/opt/osint-check`. Keep your local `.env`, `config/` and `certs/` when updating. Back up the settings and Docker volumes before making changes.

<details>
<summary>Network access, first sign-in and API key precedence</summary>

**Before you start:**

1. Point the host name's DNS record to the server.
2. Only open ports 80 and 443 in the firewall. Port 8484 stays internal.
3. For a purely internal host name, enable the `tls internal` line in `deploy/Caddyfile` or use a company certificate.
4. Preferably do not expose the tool to the internet, only to the company network or VPN. `Caddyfile` contains a template for an IP allowlist.
5. Add all your own domains under `internal_domains`. `*.example.com` and internationalized domain names work too.

Open the configured HTTPS address. During the first setup, enter the code from `sudo docker compose exec app cat /data/setup-code` in `deploy/` and choose a team password with at least 12 characters. The code is valid once and is renewed if the service restarts before setup. If a password is already set through the environment or configuration, there is no code and you can sign in directly.

You can set API keys in two ways: in `.env` (`OSINT_VIRUSTOTAL_KEY` etc.) or after signing in under **Sources** in the web interface. Anyone with the team password can do this. **A key from the web interface overrides the key for the same service from `.env`**, also after restarts. If you later change a key in `.env`, remove the web key under **Sources** with "Remove web key"; the key from `.env` then applies again. The three abuse.ch sources share one key.

A new key is tested with the service before it is saved, using a request that requires a valid key. It is saved only if the service accepts it. If the service rejects it or cannot be reached, nothing is saved and the previous key stays active. An empty entry or one made only of spaces is rejected and does not change the saved key. Feedback appears directly next to the key's form. The test may count as one request against the service's quota.

API clients remove a web key with `PUT /api/key` and `{"name": "...", "remove": true}`. For compatibility with earlier versions, an exactly empty `value` also removes it.

The `app_data` volume contains the salted password hash, the API keys and the lists added in the web interface. Keys are needed in plain text for requests. Protect the volume and its backups like your `.env`. The volume is kept when the container is replaced. `docker compose down -v` deletes the volumes including the credentials.

</details>

<details>
<summary>Move an existing installation out of a home directory</summary>

**Moving an existing installation out of a home directory** (example: `~/osint-check`). The password, web keys and lists are kept because Docker finds the volumes by the folder name `deploy`, which does not change:

```bash
cd ~/osint-check/deploy && sudo docker compose down
sudo mv ~/osint-check /opt/osint-check
sudo chown -R root:root /opt/osint-check
sudo chmod 600 /opt/osint-check/deploy/.env
cd /opt/osint-check/deploy && sudo docker compose up -d --wait
```

Back up the settings and the `app_data` volume as described in [INSTALL.md](INSTALL.md#backup-and-restore).

</details>

## Reset or change the password

<details>
<summary>Reset the team password or change OSINT_PASSWORD</summary>

Run these commands in `/opt/osint-check/deploy`. Everyone is signed out afterwards; share the new password through a secure channel. Change the password when someone leaves the team.

**Password set in the browser (default):**

```bash
sudo docker compose exec app rm /data/password.json
sudo docker compose restart app
sudo docker compose exec app cat /data/setup-code
```

Open the tool, enter the setup code and choose a new password with at least 12 characters. The code is valid once; if it is rejected, it was already used or the app restarted, so fetch it again with the last command.

**Password set in `.env`:** if `OSINT_PASSWORD` is set, it takes precedence over the password set in the browser and there is no setup code. Change or look up the value with `sudo nano .env`, then run `sudo docker compose up -d`. `docker compose restart` does not pick up changes to `.env`. Avoid `$`, `#`, quotes and spaces in the value. To go back to setting the password in the browser, leave `OSINT_PASSWORD=` empty, run `sudo docker compose up -d` and follow the steps above.

</details>

## Operation

Run these commands in `/opt/osint-check/deploy` (with `sudo`, or as a member of the `docker` group).

- Reset all web keys at once: `docker compose exec app rm /data/keys.json`, then `docker compose restart app`. Remove individual keys under **Sources**.
- The logs (in German) contain sign-ins, the number of checked values, and changes to API keys and lists, each with the client IP, but never the values or keys themselves. `docker compose logs app | grep API-Key` shows key changes, `grep "Lokale Liste"` shows list changes.

<details>
<summary>HTTPS inspection (SSL scanning), reverse proxies and access controls</summary>

**HTTPS inspection (SSL scanning) on Ubuntu.** If the company proxy inspects outgoing API connections, its CA must be in the Docker host's certificate store. If `/etc/ssl/certs/ca-certificates.crt` exists on the host as a bundle file, add this line under `services.app.volumes` in `deploy/docker-compose.yml`:

```yaml
      - /etc/ssl/certs/ca-certificates.crt:/etc/ssl/certs/ca-certificates.crt:ro
```

Then run `docker compose up -d --force-recreate app` in `deploy/`.

**Your own proxy instead of Caddy:** start with `--trust-proxy` and make the service reachable only for the proxy. The proxy must pass the original `Host` and set `X-Forwarded-Proto` and `X-Forwarded-For`, for nginx e.g. `proxy_set_header Host $host`.

**When running as a server:**

- Sources and checks are locked until setup is complete. A configured `OSINT_PASSWORD` takes precedence over the stored password.
- Everyone shares one team password. There are no individual accounts and no record of who checked what.
- Sign-in throttling: 5 failed attempts per minute per IP and 30 in total, also for concurrent requests. Browsers that have signed in successfully before get a device cookie and only count against their own limit, so attacks from outside cannot lock the team out. After a restart, all browsers count as new again.
- API keys stay on the server and never appear in the interface.
- Limits and caches apply to the whole team.

</details>

<details>
<summary>Remove the installation and delete all stored data</summary>

**Start from scratch:**

```bash
cd /opt/osint-check/deploy
sudo cp .env config/config.json ~/          # optional: back up settings
sudo docker compose down -v --rmi local     # delete containers, volumes and the built image
cd / && sudo rm -rf /opt/osint-check
```

This also deletes the password, web keys, web lists and certificates. With `tls internal`, the new root certificate must be distributed again afterwards. To reset only the app and keep the certificates: `sudo docker compose down`, `sudo docker volume rm <folder>_app_data` (the name starts with the Compose project, usually the folder name `deploy`; check it with `sudo docker volume ls`), `sudo docker compose up -d`.

</details>

## Own lists (e.g. MISP exports)

The tool can download block lists that a web server in the company network provides as text files over HTTP or HTTPS, keep them in memory and search them on every check.

<details>
<summary>Configure lists, refresh intervals and stale data handling</summary>

**In the web interface:** sign in, open **Sources**, section "Own lists", "Add list". Enter a name, group, the address of the text file, the assessment for matches and the reload interval, then "Load and save". The list is downloaded once right away. If it cannot be reached or contains no recognizable values, nothing is saved and the previous version stays active; the message appears next to the list form. Lists can also be edited there (e.g. a new address) and removed. They are stored in `/data/lists.json` and survive restarts and updates.

**In the configuration:** alternatively in `config/config.json` under `local_lists`. These lists appear in the interface but can only be changed in the file:

```json
"local_lists": [
  { "id": "misp-hashes", "name": "MISP hashes", "url": "http://10.0.0.20/blocklist/hashes.txt", "group": "misp" },
  { "id": "misp-ips",    "name": "MISP IPs",    "url": "http://10.0.0.20/blocklist/ips.txt",    "group": "misp" },
  { "id": "misp-urls",   "name": "MISP URLs",   "url": "http://10.0.0.20/blocklist/urls.txt",   "group": "misp" }
]
```

| Field | Meaning |
|---|---|
| `id` | Short name of `a-z`, `0-9`, `-`, `_`. The source is then called `liste-<id>`, also in `disabled_sources` |
| `name` | Shown in the interface, defaults to the `id` |
| `url` | `http://` or `https://`, without credentials |
| `group` | Lists from the same origin together count as **one** vote. Give all exports from one MISP instance the same group |
| `verdict` | Assessment for matches: `malicious` (default), `suspicious` or `clean` (allowlist) |
| `refresh_minutes` | How long a downloaded list is valid, default 15, allowed 1 to 1440 |
| `auth_env` | Optional: name of a variable from `.env` whose value is sent as the `Authorization` header, e.g. a MISP auth key for `/attributes/text/download/…`. Only allowed with an `https://` address; with `http://` the service does not start |

**Format:** one value per line (hash, IP, network in CIDR notation, domain or URL). Empty lines and lines starting with `#` are skipped. For CSV or tab-separated lines, the first recognizable value counts and further columns are ignored. Values are normalized like the input: hashes regardless of case, URLs regardless of `http`/`https`. A URL also matches if its host is on the list as a domain or IP. A list may be at most 32 MB.

**Refreshing:**

- A downloaded list is valid for `refresh_minutes`. Results of local lists are not cached for an hour, so new entries take effect after `refresh_minutes` at the latest.
- While a list is valid, it is only queried for the types it contains: a pure hash list does not appear for URLs. If it contains domains or IPs, it is also queried for URLs (match via the host).
- Once a list has expired, it is queried for every type and downloaded again. An empty list, or a hash list that later gains IPs or domains, is therefore picked up after the next expiry, whatever type is being checked.
- Only one download per list runs at a time. Other checks wait for it, as long as their own check is still running. Downloads do not block the sources overview or the start of new checks.

**Stale data:**

- If the web server cannot be reached, the last successfully downloaded version is used for up to 24 hours, and the assessment shows a warning with its date. A new attempt follows after one minute at the earliest.
- Without a valid version (never downloaded or older than 24 hours), the list appears as an error for that check.
- A cancelled check does not count as a failed download.

**Notes:**

- Local lists also check **internal values** (private IPs, your own domains), because nothing leaves the company network.
- An invalid entry in `local_lists` prevents the start; `docker compose logs app` names the reason. Invalid or duplicate lists from the web interface are skipped with a log message.
- The app container must be able to reach the web server. If `HTTPS_PROXY` or `HTTP_PROXY` is set, add the web server to `NO_PROXY`. For HTTPS with your own CA, mount the CA as described under "HTTPS inspection".
- Over plain HTTP, someone on the network can modify the list in transit. Use HTTPS where possible. Lists without authentication may stay on HTTP inside the company network.
- Logs and error messages show only the list's ID and host, never the path or query of its address (they may contain tokens).

</details>

## Email analysis

![Email analysis: the sender is not confirmed by DKIM, warnings, and the extracted indicators grouped by attachments, sender and links (example data with fictional domains)](docs/images/screenshot-email.png)

Select **Analyze email …** or drop an `.eml` file onto the input area. Outlook `.msg` files are not supported. Outlook on the web, the new Outlook and Thunderbird can save emails as `.eml`.

The email is sent to the OSINT-Check server, parsed in memory and discarded. Nothing is stored, and the log only records counts. The tool never renders or runs anything from the email: attachments are hashed and their structure is checked for warning signs, HTML is only searched for links and never displayed, and no address from the email is ever loaded.

<details>
<summary>Sender verification, warnings, checked values and export limits</summary>

**What is shown in the email card:**

- Sender, Reply-To, Return-Path, date and the delivering mail server
- **Sender confirmed or not (own check):** OSINT-Check verifies the DKIM signatures of the email itself and fetches the signing key and the DMARC record of the sender domain via DNS. The sender (`From`) counts as confirmed if a valid signature comes from the same domain, or from the same organizational domain unless the DMARC record requires an exact match (`adkim=s`). If the domain publishes `p=reject` or `p=quarantine` and the sender is not confirmed, this is shown as a strong warning. A signature can also fail because the email was modified on the way (forwarding, disclaimers, mailing lists) or because the key was replaced since. SPF is not verified by OSINT-Check itself: it would need the IP your mail server saw at delivery, and it only covers the technical sender (Return-Path), not the visible one. At most 5 signatures with at most 200 signed header fields each are checked, every DNS lookup has a 4-second limit and the check uses a 10-second context deadline (not a hard CPU execution limit). An email with more than one `From` header or several addresses in it is never confirmed and gets a warning, because the signature may cover a different sender than the one shown. The headers are read with the same code as the signature check; if they cannot be read completely and unambiguously, the sender is never confirmed either. If the DMARC record cannot be retrieved, only a signature of exactly the sender domain confirms the sender. Signatures are also checked after their expiry time (`x=`); many newsletter services limit it to a few hours, while emails are usually checked later. The email card shows the expiry next to the signature. To switch it off (no DNS lookups to the sender's domain), set `"mail_dkim": false` in `config.json`
- **Emails saved from Outlook or Exchange:** Exchange does not keep the original email, so the text of a saved email often differs from what was signed. If a signature of the sender domain is valid for the headers and only the text changed, the sender shows **cannot be verified** instead of a forgery warning. A signature copied onto other headers, or a changed sender, still counts as not confirmed
- SPF, DKIM and DMARC as stated by the receiving mail server in the topmost `Authentication-Results` header, with the server that added it (authserv-id) and the header itself. Microsoft's header without an authserv-id is read too, including `compauth`, Microsoft's overall assessment at delivery. **These results are taken over, not recalculated.** The results are only reliable if the topmost header was added by your own mail server, for example when the email was saved from your own mailbox. Older headers could be forged by the sender and are never used, even if the topmost one says `none`. Comments, quoted values and escape characters in the header are parsed according to RFC 8601, so text inside them is never read as a result. Without `Authentication-Results`, the topmost `Received-SPF` header is shown instead
- Links from the text, the HTML (including hidden targets behind link text, forms and meta refreshes), HTML attachments and forwarded emails. Punctuation directly after a URL in plain text (such as `.`, `!` or an unmatched `)`) is not treated as part of the URL; the email card shows what was cut off
- Attachments with name, type, size and SHA-256, including attachments of forwarded emails
- **Warning signs inside attachments:** macros in Office files (also in old `.doc` and `.xls` files and when the extension hides them), Office files that load a template or object from the internet, password-protected ZIP and Office files, risky file names inside ZIP and Office files, programs with a harmless name and content that does not match the extension. If an Office file loads something from the internet, its address is listed with the links and the domain is checked

**Warnings:** a display name that contains an email address with a different domain than the real sender (subdomains and other addresses of the same registrable domain are not reported, so two different accounts at the same mail provider are not either) or mentions one of your `internal_domains` although the address is external, Reply-To or Return-Path with a different domain than the sender, failed or missing SPF/DKIM/DMARC, link text that shows a different domain than the actual target, links with personal data or tokens, links to file sharing services, attachments that can run code (e.g. `.exe`, `.js`, `.lnk`, `.iso`, `.html`, macro-enabled Office formats such as `.docm`), double extensions such as `invoice.pdf.exe`, and file names with direction characters.

**What is checked:**

| Value | Checked |
|---|---|
| Attachment hashes, the delivering server's IP, the domains of sender, Reply-To and Return-Path | automatically |
| Domains of links | automatically, except file sharing services such as Dropbox, OneDrive/SharePoint, Google Drive or WeTransfer (the domain says nothing there) |
| Full URLs | only when ticked in the email card, then **Also check selected URLs** |

Full URLs in emails often contain personal data: unsubscribe links with the recipient's address, password reset links or tracking IDs. Links to file sharing services are the access to the file itself; checking them shares that access with the services. The email card marks such links.

**What the attachment check cannot do:** it is not a virus scanner. It reports that a file contains macros, not whether they are harmful, and no warning does not mean that a file is safe. It does not look into files inside a ZIP (only their names), into RAR or 7z archives or behind a password. It does not detect macros in old `.ppt` files, Excel 4.0 macros in old `.xls` files, DDE fields, embedded objects or password protection of old `.doc`, `.xls` and `.ppt` files. Nothing is run or stored, and attachments are never sent to an outside service.

**Limits:** at most 25 MB per email, 300 MIME parts, 10 levels of nesting, 3 forwarded emails inside each other, 50 MB of decoded content and 500 different links. For the look inside attachments: 20,000 ZIP entries and 8 MB of unpacked Office metadata per email; an attachment above these limits is marked as not completely checked. At most two emails are analyzed at the same time. When a limit is reached, the email card says so. At most 100 values are checked at once; values above the limit are listed under the results as not checked. **Also check selected URLs** checks only the newly ticked URLs (at most 100) and adds them to the same results; earlier findings stay.

The **Print / PDF** report uses the browser's print dialog ("Save as PDF"). It always shows values defanged, replaces query values and fragments of URLs with `…` and shortens email addresses to their first character and domain; hashes, IPs, domains and paths stay complete. It contains no links, loads nothing from outside and does not include the email text. It keeps the receiving server's `Authentication-Results` apart from OSINT-Check's own DKIM check. Page numbers depend on the browser (Chromium prints them).

All exports state whether the check is complete, incomplete (values above the limit, unrecognized values, errors or quota limits), cancelled or still running, and for each value how it was selected (input, automatic, selected or deferred). Values that were not checked are listed too. The report and the JSON export also include the email summary (also without a check, e.g. if the email has no checkable values) and the origin of each value. The CSV export has one row per value and source with the columns "File / origin" and "Selection", rows for values that were not checked and a last row with the state, but no email summary. File names from local hashing belong to one check only and are never carried over to a later check of the same hash. Exports with full URLs can contain personal data; treat them accordingly. In the report, all text from the email or from services is escaped, so it cannot create links, images or HTML.

</details>

## Investigate further

The details of every value include buttons for ANY.RUN TI Lookup, ANY.RUN Safebrowsing (URLs and domains, starts a session with the value) and Joe Sandbox. They open the service's page and copy the value to the clipboard. Whether ANY.RUN's search link fills in the value directly is not guaranteed; it is then ready to paste. You need an account with the service. Free analyses are public there, so do not submit confidential files or URLs. Internal values get no buttons.

After signing in, the footer shows the running version and links to this repository and its documentation. The tool itself never contacts GitHub.

## What goes where

- **Files:** only the SHA-256 hash leaves the browser. File name and content stay local.
- **Emails:** the email goes to the OSINT-Check server, not to the services. Only the selected indicators are sent on: domains, IPs and hashes, full URLs only if you tick them. Subject, text and recipients are never sent. For the DKIM check, the server asks DNS for the signing key and DMARC record of the sender domain; whoever runs that domain's DNS can see that a lookup happened (switch off with `"mail_dkim": false`).
- **Internal values:** private IPs, host names such as `.local` or `.corp` and all domains from `internal_domains` are excluded from external services. Only your own lists check internal values. Host names are normalized according to Unicode UTS 46 (IDNA2008) before the comparison, so full-width letters, ligatures, mathematical letters, invisible characters, other Unicode dots and both spellings of `ß` count as the internal domain they stand for (`intranet.fir\u00adma.de` is `intranet.firma.de`). In emails, links with such characters get a warning. Look-alike letters from other scripts (homoglyphs such as a Cyrillic `і`) form a different domain and are not excluded.
- **Everything else:** the value is sent to the services and is probably logged there. URLs from emails often contain tokens or addresses; the tool warns about typical parameters but still sends the URL if you select it for checking.
- **New scans:** automatic lookups query existing data without starting scans or uploading files to providers. Unknown files therefore stay "No finding".

## Assessment

<details>
<summary>Verdict thresholds and handling of internal values</summary>

| Level | Rule |
|---|---|
| Malicious, high | at least two independent sources report malicious, without contradiction |
| Malicious, medium | one source malicious plus a further indication, or two sources with a contradiction |
| Malicious, low | only one source reports malicious |
| Suspicious | clear indications or several weak indications |
| No finding | sources answered without relevant matches. This does **not** mean the value is safe |
| Not checked | no source answered |
| Internal | internal value, not sent to external services (details below) |

The abuse.ch services together count as one vote. A domain registered less than 30 days ago counts as suspicious. VirusTotal rates files as malicious from 15 engines, URLs, domains and IPs from 5. AbuseIPDB counts as malicious from score 70 and suspicious from 40. An AbuseIPDB response without the required fields (IP, score, number of reports) or for a different IP is shown as an error of that source, not as clean; a real score of 0 stays clean. The thresholds are in `internal/sources/adapters.go` and should be adapted to your practice. Always check manually before blocking, especially CDN addresses.

**Internal values** are only checked against your own lists:

| Situation | Result |
|---|---|
| No own list applies | "Internal", not transmitted |
| A list reports a match | normal assessment (e.g. "Malicious, low") with the note "internal value, checked against local lists only" |
| All lists answered without a match | "Internal", checked against local lists with no matches. Warnings about stale lists stay visible |
| Value is on an allowlist | "Internal", listed on a local allowlist |
| All lists failed or the check was cancelled | "Not checked" with the note on internal values |
| Some lists failed | assessment of the lists that answered, with the note "Incomplete: x of y sources answered" |
| Check still running | "Running" |

</details>

## Known limitations

- Internal-domain filtering recognizes equivalent Unicode spellings, but not homoglyphs: a domain with look-alike letters from another script (for example a Cyrillic `і`) is a different domain and is sent to external services. Do not rely on this filter as the sole protection for confidential URLs.
- The integrations are tested with simulated responses based on the current documentation, including empty, truncated and foreign answers and HTTP errors, not against the real services. After installing or updating, run **Test connection** once for every source under **Sources**.
- Daily counters and the source status are kept in memory and start again after a restart.
- With 4 requests per minute, 100 values take about 25 minutes at VirusTotal. The interface must stay open; abandoned checks end after 3 minutes.
- In company networks, set `HTTPS_PROXY` and `NO_PROXY` in the service environment if needed.
- Domain age: not every TLD publishes the registration date via RDAP; it then shows "not published". `data.iana.org` and the registries' RDAP servers must be reachable.
- If the Feodo list cannot be updated after its one-hour cache expires, the source is shown as an error. Stale Feodo data is not used as a current check.
- DKIM check of emails: the server must be able to resolve DNS TXT records. If DNS is blocked, the sender shows "no result" instead of confirmed or not confirmed.

## Third-party code

- `golang.org/x/net` (HTML parser, public suffix list and IDNA) and `golang.org/x/text` (Unicode tables required by IDNA), vendored in `vendor/`, BSD license
- `internal/thirdparty/msgauth`: the `dkim` and `dmarc` packages of [go-msgauth](https://github.com/emersion/go-msgauth) v0.7.1, MIT license; see the README there for the local modifications
