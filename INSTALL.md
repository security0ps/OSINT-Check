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

## 7. Back up

Set up the backup described in [Backup and restore](#backup-and-restore).

## Updating to a new version

When a new version is published on GitHub:

```bash
cd /opt/osint-check
sudo git rev-parse HEAD | sudo tee /root/osint-previous-version   # for a rollback
sudo git switch main                 # needed after a rollback
sudo git pull --ff-only origin main
cd deploy
sudo docker compose up -d --build --wait
```

Reload the page in the browser (Ctrl+Shift+R). The password, API keys, lists and certificates are kept. Everyone is signed out.

The first line of `sudo docker compose logs app` shows the running version, commit and Go version. To include the commit, start with `sudo OSINT_COMMIT=$(sudo git rev-parse --short HEAD) docker compose up -d --build --wait` (`git` needs `sudo` because the folder belongs to `root`).

### Updating with own changes

If `git pull` reports that your changes to `Caddyfile` or `docker-compose.yml` would be overwritten:

```bash
cd /opt/osint-check
sudo git stash
sudo git pull --ff-only origin main && sudo git stash pop
```

Only continue if both commands succeed. If `git pull` fails, run `sudo git stash pop` to get your files back. If `git stash pop` reports a conflict, the running service is not affected. Resolve the conflict in the named file, run `sudo git diff` to check that your IP allowlist is still there, then `sudo git stash drop`. Never run `docker compose up` while your changes are stashed: the service would start with the default `Caddyfile` and without your IP allowlist.

Then start:

```bash
cd deploy
sudo docker compose up -d --build --wait
sudo docker compose restart caddy   # only if the Caddyfile changed
```

Caddy reads the `Caddyfile` only when it starts, so a changed `Caddyfile` needs `restart caddy`.

To go back to the previous version:

```bash
cd /opt/osint-check
sudo git checkout "$(sudo cat /root/osint-previous-version)"
cd deploy && sudo docker compose up -d --build --wait
```

## Backup and restore

The backup consists of two parts. Both contain secrets (API keys, password hash, `.env`): store them encrypted, e.g. with `gpg -c` or in an encrypted backup system, and never commit them to Git.

| Part | Contents |
|---|---|
| Settings | `.env`, `config/`, `Caddyfile` and `docker-compose.yml` (with your changes) |
| `app_data` volume | password hash, API keys and lists from the web interface |
| `caddy_data` volume | only needed with `tls internal`: Caddy's root certificate, which the clients trust |

The commands find the volumes through the containers (`--volumes-from`), so they work whatever the Compose project or folder is called. Run them in the folder with `docker-compose.yml`. `${APP:?}` stops with an error if the container is not found.

```bash
cd /opt/osint-check/deploy
sudo mkdir -p -m 700 /root/osint-backup
sudo tar czf /root/osint-backup/settings.tgz .env config Caddyfile docker-compose.yml
APP=$(sudo docker compose ps -aq app)
sudo docker compose stop app
sudo docker run --rm --volumes-from "${APP:?app container not found}:ro" -v /root/osint-backup:/backup alpine:3.24.4 tar czf /backup/app_data.tgz -C /data .
sudo docker compose start app
# only with tls internal:
CADDY=$(sudo docker compose ps -aq caddy)
sudo docker run --rm --volumes-from "${CADDY:?caddy container not found}:ro" -v /root/osint-backup:/backup alpine:3.24.4 tar czf /backup/caddy_data.tgz -C /data .
sudo chmod 600 /root/osint-backup/*
```

Then encrypt the files and move them to your backup storage.

**Restore** on a new server that has the code under `/opt/osint-check` (steps 1 and 2):

```bash
cd /opt/osint-check/deploy
sudo tar xzf /root/osint-backup/settings.tgz
sudo docker compose create --build
APP=$(sudo docker compose ps -aq app)
sudo docker run --rm --volumes-from "${APP:?app container not found}" -v /root/osint-backup:/backup alpine:3.24.4 tar xzf /backup/app_data.tgz -C /data
# only with tls internal:
CADDY=$(sudo docker compose ps -aq caddy)
sudo docker run --rm --volumes-from "${CADDY:?caddy container not found}" -v /root/osint-backup:/backup alpine:3.24.4 tar xzf /backup/caddy_data.tgz -C /data
sudo docker compose up -d --wait
```

`tar` keeps the owner and permissions of the files. Test the restore once on a separate test server before you rely on it.

## Updating the base images

Go, Alpine and Caddy are pinned to fixed versions so that a build is reproducible. Check for new versions about once a month and after Go or Caddy security announcements:

- Go and Alpine: `GO_IMAGE` and `RUNTIME_IMAGE` at the top of `Dockerfile`, and `go-version` in `.github/workflows/linux.yml`
- Caddy: `image:` of the `caddy` service in `deploy/docker-compose.yml`

Then run `sudo docker compose up -d --build --wait`. To also pin the exact image content, add the digest after the tag, for example `golang:1.27.4-alpine@sha256:…`. Show the digest with:

```bash
sudo docker pull golang:1.27.4-alpine
sudo docker image inspect --format '{{index .RepoDigests 0}}' golang:1.27.4-alpine
```
