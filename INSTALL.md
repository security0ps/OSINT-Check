# Installing OSINT-Check

This guide sets up OSINT-Check from scratch on a Linux server (Ubuntu or Debian) and explains how to update it when a new version is published on GitHub. More details on configuration and operation are in the [README](README.md).

## Requirements

- A Linux server with `sudo` (about 1 vCPU and 1 GB RAM)
- A host name whose DNS record points to the server
- Inbound ports 80 and 443, preferably only from the company network or VPN
- Outbound HTTPS to the threat intelligence services, `data.iana.org`, the registries' RDAP servers, `github.com` and, if used, the web server with your own lists

## 1. Install Docker and Git

```bash
curl -fsSL https://get.docker.com | sudo sh
sudo apt install -y git
```

## 2. Get the code

Install under `/opt/osint-check`, not in a home directory, so the service does not depend on a personal account. The folder belongs to `root`; use `sudo` for all commands.

```bash
sudo git clone https://github.com/security0ps/OSINT-Check.git /opt/osint-check
cd /opt/osint-check/deploy
```

All following commands run in `/opt/osint-check/deploy`.

## 3. Configure

Create `.env` and set the host name (without `https://` and without a port). Leave the password and the API keys empty.

```bash
sudo cp .env.example .env
sudo chmod 600 .env
sudo nano .env
```

```ini
SITE_ADDRESS=osint.example.com
```

Create `config/config.json` and list your own domains. Values from these domains are never sent to external services.

```bash
sudo mkdir -p config
sudo cp config.example.json config/config.json
sudo chmod 755 config && sudo chmod 644 config/config.json
sudo nano config/config.json
```

```json
{
  "internal_domains": ["example.com", "*.example.local"],
  "disabled_sources": [],
  "limits": {}
}
```

In `Caddyfile` (`sudo nano Caddyfile`):

- **Certificate:** leave it as it is for a publicly resolvable host name (Caddy gets a certificate automatically). For an internal host name, enable `tls internal` and distribute Caddy's root certificate to the clients.
- **Access:** enable the IP allowlist and enter your networks, for example `10.0.0.0/8 192.168.0.0/16`.

## 4. Start

```bash
sudo docker compose up -d --build --wait
```

The first build takes a few minutes.

## 5. Set the team password

```bash
sudo docker compose exec app cat /data/setup-code
```

Open `https://<SITE_ADDRESS>`, enter the code and choose a team password with at least 12 characters.

## 6. Add API keys and lists

Sign in and open **Sources**:

- Enter the API keys of the services you use and click **Test and save**.
- Under **Own lists**, add block lists from a web server in your network (e.g. MISP exports, one value per line).

Back up `.env` and `config/config.json`, e.g. in a password manager or the server backup. They are the only files that cannot be restored from GitHub.

## Updating to a new version

When a new version is published on GitHub:

```bash
cd /opt/osint-check
sudo git log --oneline -1            # note the current version
sudo git pull --ff-only origin main
cd deploy
sudo docker compose up -d --build --wait
```

Reload the page in the browser (Ctrl+Shift+R). The password, API keys, lists and certificates are kept. Everyone is signed out.

If `git pull` reports that your changes to `Caddyfile` or `docker-compose.yml` would be overwritten, run `sudo git stash`, then the update commands, then `sudo git stash pop`.

To go back to the previous version:

```bash
cd /opt/osint-check
sudo git checkout <noted version>
cd deploy && sudo docker compose up -d --build --wait
```
