# Install Neximus Cockpit

Supported: Ubuntu 22.04 / 24.04, Debian 12, x86_64, a fresh server or one being migrated from aaPanel
(see the steps at the top of `scripts/migrate-aapanel.sh`).

## Quick install from GitHub Releases

```bash
curl -fsSL https://github.com/rznurrochman/neximus-cockpit/releases/latest/download/get.sh | sudo bash -s -- --admin-user andi
```

`get.sh` checks the OS, downloads the latest release (or `--version vX.Y.Z`) and `SHA256SUMS`, verifies the checksum,
unpacks it to `/opt/neximus-cockpit/releases/<tag>` (symlink `current`, the three newest kept) and runs
`scripts/install.sh` with the remaining options. Run it again to update. `--download-only` stops before the installer.

## Build a release (on your machine)

```bash
scripts/build-release.sh            # frontend + binaries in an Ubuntu 22.04 container → dist/cockpit-<v>-x86_64.tar.gz
```

The binaries are built in a container on purpose: a binary built on a newer desktop distro needs a newer glibc than
Ubuntu 22.04 has.

## Install (on the server, as root)

```bash
tar xzf cockpit-<v>-x86_64.tar.gz && cd cockpit-<v>-x86_64
./scripts/install.sh --admin-user andi            # add --dry-run first to see every step
```

What it does (idempotent, run it again to repair):

- **Repositories:** nginx.org (stable), ondrej/sury PHP, MariaDB 10.11 LTS (`--mariadb distro` uses the distro's version instead), and Docker when missing.
- **Packages:**
  - nginx, `php8.3-fpm` with common extensions (`--php "8.3 8.2"` for more versions);
  - mariadb-server;
  - certbot with `python3-certbot-dns-cloudflare`;
  - Pure-FTPd, configured with virtual users (PureDB), chroot, TLS and passive ports 39000–40000;
  - ufw, zstd, rsync;
  - PostgreSQL with `--with-postgresql`.
- **The `cockpit` system user** runs the web API and is in the `docker` group.
- **Folders:**
  - `/var/lib/cockpit` (database, backups, stacks);
  - `/etc/cockpit`:
    - `secret.key`;
    - `cockpit.env`;
    - `db.env`, which holds the panel's MariaDB/PostgreSQL admin passwords (0600);
    - `ssl/`;
  - `/var/www/users` (tenant homes).
- **Binaries and services:**
  - `/usr/local/bin/cockpit` (API + SPA, `cockpit.service`, unprivileged and sandboxed);
  - `/usr/local/bin/cockpit-agent` (root daemon on `/run/cockpit/agent.sock`, `cockpit-agent.service`).
- **Panel setup:**
  - writes the nginx base files (`cockpit-agent bootstrap`);
  - creates the panel's database login `cockpit_admin`;
  - creates the first administrator, asking for a password (with `--yes` one is generated and shown once).
- **Firewall:** ufw allows 22, 80, 443, 21, 39000–40000 (TCP) and the panel port (default 7843, `--panel-port`). After a
  migration from aaPanel, `migrate-aapanel.sh firewall` also closes the ports aaPanel left open.

Open `https://<server-ip>:7843/`. The certificate is self-signed until you attach a domain: add a Proxy Host for
`panel.example.com` → `127.0.0.1:7800` with Let's Encrypt.

## Security notes

- **The `docker` group is root-equivalent.** Anyone controlling the `cockpit` user can start a privileged container. The API is sandboxed by systemd and refuses dangerous container settings for tenants (`privileged`, host mounts outside the tenant's home, `docker.sock`…). Turn the Docker module off per user if you do not need it.
- **Every root action goes through `cockpit-agent`** as typed operations, never as shell text. Only the `cockpit` user may use its socket.
- **Back up `/etc/cockpit/secret.key`.** Saved passwords (databases, Cloudflare tokens) cannot be decrypted without it.

## Files

| Path | What |
|---|---|
| `/var/lib/cockpit/cockpit.db` | panel database (SQLite) |
| `/etc/cockpit/cockpit.env` | `COCKPIT_LISTEN`, `COCKPIT_PANEL_PORT`, `COCKPIT_WEB_USER` |
| `/etc/cockpit/db.env` | `COCKPIT_MARIADB_PASSWORD`, `COCKPIT_POSTGRES_PASSWORD` |
| `/etc/nginx/cockpit/` | nginx files written by the agent |
| `/var/log/nginx/cockpit/` | access/error logs per site |
| `/var/www/users/<user>/` | tenant home: `sites/`, `logs/`, `tmp/` |
| `/var/log/cockpit-install.log` | installer log |

Logs: `journalctl -u cockpit -u cockpit-agent`. Lost admin password: `sudo -u cockpit cockpit admin --username admin`
(reads the new password from stdin).
