# OSINT-Check

Checks URLs, hashes, IPs, domains and local files against several threat intelligence services in parallel. The web interface (German and English) runs with Docker Compose behind Caddy.
<img width="1512" height="853" alt="image" src="https://github.com/user-attachments/assets/88fd7273-49cc-43c3-974a-72c01bfa19a5" />

```text
Input (text or file)
        │  File: the SHA-256 is computed in the browser, the file stays local
        ▼
Detection and normalization ──► internal values: local lists only
        │
        ▼
Queue per service (rate limits, 1 h cache)
        │
        ▼
VirusTotal · AbuseIPDB · urlscan.io · URLhaus · MalwareBazaar
ThreatFox · AlienVault OTX · CIRCL hashlookup · Feodo Tracker
Domain age (RDAP) · own lists in the company network (e.g. MISP)
        │
        ▼
Rule-based assessment · details per source · export (CSV, JSON, report)
```

## Licenses of the free plans

Check these before using the tool at work. Information as of November 2026.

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

## Installation with Docker Compose

For a step-by-step setup from scratch and updates, see [INSTALL.md](INSTALL.md). This section adds background and options.

You need Docker with Compose and Git. The configuration lives in `deploy/`.

Install the tool under `/opt/osint-check`, not in a personal home directory. If that account is removed, `.env`, `config/` and `certs/` would be lost with it, and other admins could not manage the service. The folder belongs to `root`; admins work in it with `sudo`. All commands below assume this path; adjust it if you install elsewhere.

**First installation**

```bash
sudo git clone https://github.com/security0ps/OSINT-Check.git /opt/osint-check
cd /opt/osint-check/deploy
sudo cp -i .env.example .env
sudo chmod 600 .env                       # then set SITE_ADDRESS: sudo nano .env
sudo mkdir -p config
sudo cp -i config.example.json config/config.json   # add your own domains
sudo chmod 644 config/config.json         # contains no secrets, the service runs without root
sudo docker compose up -d --build --wait
sudo docker compose exec app cat /data/setup-code
```

Members of the `docker` group can run `docker compose` without `sudo`; `git`, `cp` and editing `.env` still need it.

**Moving an existing installation out of a home directory** (example: `~/osint-check`). The password, web keys and lists are kept because Docker finds the volumes by the folder name `deploy`, which does not change:

```bash
cd ~/osint-check/deploy && sudo docker compose down
sudo mv ~/osint-check /opt/osint-check
sudo chown -R root:root /opt/osint-check
sudo chmod 600 /opt/osint-check/deploy/.env
cd /opt/osint-check/deploy && sudo docker compose up -d --wait
```

Back up `.env` and `config/config.json` separately, e.g. in a password manager or the server backup. They are the only files that cannot be restored from GitHub.

Open the configured HTTPS address. During the first setup, enter the code from the last command and choose a team password with at least 12 characters. The code is valid once and is renewed if the service restarts before setup. If a password is already set through the environment or configuration, there is no code and you can sign in directly.

You can set API keys in two ways: in `.env` (`OSINT_VIRUSTOTAL_KEY` etc.) or after signing in under **Sources** in the web interface. Anyone with the team password can do this. **A key from the web interface overrides the key for the same service from `.env`**, also after restarts. If you later change a key in `.env`, remove the web key under **Sources** with "Remove web key"; the key from `.env` then applies again. The three abuse.ch sources share one key.

A new key is tested with the service before it is saved, using a request that requires a valid key. It is saved only if the service accepts it. If the service rejects it or cannot be reached, nothing is saved and the previous key stays active. An empty entry or one made only of spaces is rejected and does not change the saved key. Feedback appears directly next to the key's form. The test may count as one request against the service's quota.

API clients remove a web key with `PUT /api/key` and `{"name": "...", "remove": true}`. For compatibility with earlier versions, an exactly empty `value` also removes it.

The `app_data` volume contains the salted password hash, the API keys and the lists added in the web interface. Keys are needed in plain text for requests. Protect the volume and its backups like your `.env`. The volume is kept when the container is replaced. `docker compose down -v` deletes the volumes including the credentials.

**Before you start:**

1. Point the host name's DNS record to the server.
2. Only open ports 80 and 443 in the firewall. Port 8484 stays internal.
3. For a purely internal host name, enable the `tls internal` line in `deploy/Caddyfile` or use a company certificate.
4. Preferably do not expose the tool to the internet, only to the company network or VPN. `Caddyfile` contains a template for an IP allowlist.
5. Add all your own domains under `internal_domains`. `*.example.com` and internationalized domain names work too.

## Reset or change the password

Run these commands in `/opt/osint-check/deploy`. Everyone is signed out afterwards; share the new password through a secure channel. Change the password when someone leaves the team.

**Password set in the browser (default):**

```bash
sudo docker compose exec app rm /data/password.json
sudo docker compose restart app
sudo docker compose exec app cat /data/setup-code
```

Open the tool, enter the setup code and choose a new password with at least 12 characters. The code is valid once; if it is rejected, it was already used or the app restarted, so fetch it again with the last command.

**Password set in `.env`:** if `OSINT_PASSWORD` is set, it takes precedence over the password set in the browser and there is no setup code. Change or look up the value with `sudo nano .env`, then run `sudo docker compose up -d`. `docker compose restart` does not pick up changes to `.env`. Avoid `$`, `#`, quotes and spaces in the value. To go back to setting the password in the browser, leave `OSINT_PASSWORD=` empty, run `sudo docker compose up -d` and follow the steps above.

## Operation

Run these commands in `/opt/osint-check/deploy` (with `sudo`, or as a member of the `docker` group).

- Reset all web keys at once: `docker compose exec app rm /data/keys.json`, then `docker compose restart app`. Remove individual keys under **Sources**.
- The logs (in German) contain sign-ins, the number of checked values, and changes to API keys and lists, each with the client IP, but never the values or keys themselves. `docker compose logs app | grep API-Key` shows key changes, `grep "Lokale Liste"` shows list changes.

**Update**

```bash
(
  set -e
  cd /opt/osint-check
  sudo git log --oneline -1  # note the current version for a rollback
  sudo git switch main
  sudo git pull --ff-only origin main
  cd deploy
  sudo docker compose up -d --build --wait
  sudo docker compose logs app | grep läuft
)
```

The last line prints the running version ("OSINT-Check … läuft auf Port 8484"). `.env`, `config/` and `certs/` are excluded from Git and stay unchanged. The password hash, web keys, web lists and certificates live in Docker volumes and are kept. Your own changes to `Caddyfile` or `docker-compose.yml` are kept as well. If `git pull` reports that they would be overwritten: `git stash`, `git pull`, `git stash pop`, and resolve any conflict markers by hand. Roll back with `sudo git checkout <commit>` and `sudo docker compose up -d --build` again; return to the latest version with the update block above. Everyone is signed out during an update.

**Start from scratch:**

```bash
cd /opt/osint-check/deploy
sudo cp .env config/config.json ~/          # optional: back up settings
sudo docker compose down -v --rmi local     # delete containers, volumes and the built image
cd / && sudo rm -rf /opt/osint-check
```

This also deletes the password, web keys, web lists and certificates. With `tls internal`, the new root certificate must be distributed again afterwards. To reset only the app and keep the certificates: `sudo docker compose down`, `sudo docker volume rm deploy_app_data` (check the name with `sudo docker volume ls`), `sudo docker compose up -d`.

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

## Own lists (e.g. MISP exports)

The tool can download block lists that a web server in the company network provides as text files over HTTP or HTTPS, keep them in memory and search them on every check.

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
| `auth_env` | Optional: name of a variable from `.env` whose value is sent as the `Authorization` header, e.g. a MISP auth key for `/attributes/text/download/…` |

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
- Over plain HTTP, someone on the network can modify the list in transit. Use HTTPS where possible.

## Investigate further

The details of every value include buttons for ANY.RUN TI Lookup, ANY.RUN Safebrowsing (URLs and domains, starts a session with the value) and Joe Sandbox. They open the service's page and copy the value to the clipboard. Whether ANY.RUN's search link fills in the value directly is not guaranteed; it is then ready to paste. You need an account with the service. Free analyses are public there, so do not submit confidential files or URLs. Internal values get no buttons.

## What goes where

- **Files:** only the SHA-256 hash leaves the browser. File name and content stay local.
- **Internal values:** private IPs, host names such as `.local` or `.corp` and all domains from `internal_domains` are never sent to external services. Only your own lists check them.
- **Everything else:** the value is sent to the services and is probably logged there. URLs from emails often contain tokens or addresses; the tool warns about typical parameters but still sends the URL.
- **New scans:** the tool does not start scans or upload anything, it only queries existing data. Unknown files therefore stay "No finding".

## Assessment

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

## Known limitations

- The integrations are tested with responses based on the documentation, not yet against the real services. When first using the tool, check every source once with a known value.
- Daily counters are kept in memory and start at 0 after a restart.
- With 4 requests per minute, 100 values take about 25 minutes at VirusTotal. The interface must stay open; abandoned checks end after 3 minutes.
- In company networks, set `HTTPS_PROXY` and `NO_PROXY` in the service environment if needed.
- Domain age: not every TLD publishes the registration date via RDAP; it then shows "not published". `data.iana.org` and the registries' RDAP servers must be reachable.
- If the Feodo list cannot be updated after its one-hour cache expires, the source is shown as an error. Stale Feodo data is not used as a current check.
