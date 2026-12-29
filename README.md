# PolyPress

<p align="center">
  <img src="branding/logo.png" alt="PolyPress Logo" width="220" />
</p>

<p align="center">
  <a href="https://github.com/TylerHats/PolyPress/releases/latest"><img src="https://img.shields.io/github/v/release/TylerHats/PolyPress?style=flat-square&labelColor=11161F&label=Release&color=10B981&logo=github" alt="Latest release" /></a>
  <a href="https://github.com/TylerHats/PolyPress/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/TylerHats/PolyPress/ci.yml?branch=main&style=flat-square&labelColor=11161F&label=Build&logo=github" alt="Build status" /></a>
  <a href="https://hub.docker.com/r/tylerhats/polypress"><img src="https://img.shields.io/docker/pulls/tylerhats/polypress?style=flat-square&labelColor=11161F&label=Docker%20pulls&color=2563EB&logo=docker" alt="Docker Hub pulls" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/TylerHats/PolyPress?style=flat-square&labelColor=11161F&label=License&color=F59E0B" alt="License" /></a>
</p>

**PolyPress** is a self-hosted, multi-tenant email newsletter platform and direct MTA. Designed as a privacy-first alternative to commercial SaaS tools, it features MultiFernet encryption at rest for stored credentials, HMAC-signed VERP bounce correlation with a tenant-wide global suppression list, durable webhook queues with replay-resistant signatures, a pre-flight deliverability linter, HttpOnly cookie + CSRF session protection, OIDC single sign-on, multi-domain SMTP connection pooling, automated bot/security scanner filtering, and non-root multi-arch Docker images.

---

## 📖 Detailed Documentation (GitHub Wiki)

All configuration guides, API endpoints, and features documentation have been moved to the [**GitHub Wiki**](https://github.com/TylerHats/PolyPress/wiki):

*   [**Installation & Setup**](https://github.com/TylerHats/PolyPress/wiki/Installation-and-Setup) — Detailed system requirements, automated setup, Docker / Portainer deployments, and onboarding.
*   [**Architecture & Security**](https://github.com/TylerHats/PolyPress/wiki/Architecture-and-Security) — Workspace multitenancy, OIDC single sign-on mapping rules, database configurations, and auto-backups.
*   [**Outbound Transports & MTA**](https://github.com/TylerHats/PolyPress/wiki/Outbound-Transports-and-MTA) — Direct MTA (Direct Send), global fallback SMTP relays, DKIM generation, and rate limits.
*   [**Bounce & Complaint Handling**](https://github.com/TylerHats/PolyPress/wiki/Bounce-and-Complaint-Handling) — Automatic bounce mailbox IMAP scanners and incoming webhook relays.
*   [**Contacts Import & Preference Center**](https://github.com/TylerHats/PolyPress/wiki/Contacts-Import-and-Preference-Center) — Delimiter-selectable CSV imports, fields schema control, subscription preference centers, and list hygiene.
*   [**Visual Email Designer**](https://github.com/TylerHats/PolyPress/wiki/Visual-Email-Designer) — Layout components, nested conditional blocks, split testing, and diagnostics.
*   [**Marketing Automations**](https://github.com/TylerHats/PolyPress/wiki/Marketing-Automations) — Visual flow building, filters, delay steps, and IF/ELSE branching pathways.
*   [**Developer REST API & Webhooks**](https://github.com/TylerHats/PolyPress/wiki/Developer-REST-API-and-Webhooks) — Integrations, transactional direct mail dispatches, and webhook payload verifications.

---

## 🛠️ High-Level System Architecture

```mermaid
graph TD
    UI[HTML5 + Alpine.js SPA] -->|API & Tracking| API[FastAPI Web Server]
    API --> DB[(SQLite Database)]
    Worker[Background Queue Worker] --> DB
    Worker -->|SMTP / Direct MTA| Internet[Recipients / External SMTP]
    IMAPWorker[IMAP Bounce Worker] -->|Poll Bounces| Mailbox[Bounce Mailbox]
    Mailbox --> IMAPWorker
    IMAPWorker --> DB
    WebhookWorker[Durable Webhook Worker] --> DB
    WebhookWorker -->|Signed Webhooks| Endpoints[External Webhook Endpoints]
```

---

## ⚡ Quick Start

### 1. Requirements
*   **OS**: Linux (Ubuntu/Debian recommended).
*   **Python**: Version 3.11 or higher (the pinned FastAPI, Uvicorn and SQLAlchemy releases require 3.11+; the Docker image uses Python 3.15).
*   **Docker** (Optional for multi-arch container deployments).

### 2. Automated Bootstrap Installation
```bash
./install.sh
```

To run manually:
```bash
source venv/bin/activate
cd backend
uvicorn main:app --host 0.0.0.0 --port 8000 --proxy-headers --forwarded-allow-ips=127.0.0.1,::1
```

### 3. Docker Compose Deployment
```bash
docker compose up -d
```

> **Note:** On startup, the Docker entrypoint automatically aligns permissions on persistent volumes (`/app/data`, `/app/backups`, `/app/certs`, `/app/branding`) and drops privileges via `su-exec` to the unprivileged `polypress` user (UID `1000`), ensuring seamless upgrades from pre-v1.11.0 root-owned volumes. If overriding `--user 1000:1000`, pre-create bind mounts owned by UID `1000` (`chown -R 1000:1000 data backups certs branding`). For production deployments behind a reverse proxy, review `POLYPRESS_MASTER_KEY`, `JWT_SECRET_KEY`, `CORS_ALLOW_ORIGINS`, and `FORWARDED_ALLOW_IPS` in `docker-compose.yml` (see [DOCKER_README.md](DOCKER_README.md) and the [Installation & Setup Wiki](https://github.com/TylerHats/PolyPress/wiki/Installation-and-Setup)).

Open http://localhost:8000 in your browser to go through the First-Open setup wizard.

> **Release automation:** publishing a GitHub Release builds the multi-arch (`linux/amd64` + `linux/arm64`) image with GitHub Actions and pushes it to Docker Hub (`tylerhats/polypress`) and GitHub Container Registry (`ghcr.io/tylerhats/polypress`) with the same tags: `:vX.Y.Z`, `:vX.Y`, `:vX` and `:latest` (stable releases only; pre-releases only get their exact tag).

---

## ⚙️ Additional Environment Variables

Core secrets and proxy settings (`POLYPRESS_MASTER_KEY`, `JWT_SECRET_KEY`, `CORS_ALLOW_ORIGINS`, `FORWARDED_ALLOW_IPS`) are covered in [DOCKER_README.md](DOCKER_README.md) and the [Installation & Setup Wiki](https://github.com/TylerHats/PolyPress/wiki/Installation-and-Setup). These optional variables are also read by the code:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `DATABASE_URL` | `sqlite:///<BASE_DIR>/polypress.db` (the directory containing `database.py`, i.e. `backend/`) (`sqlite:////app/data/polypress.db` in the bundled `docker-compose.yml`) | SQLAlchemy URL of the main database. Backup, restore and the history database path logic are SQLite-aware (see below). |
| `HISTORY_DATABASE_URL` | `polypress_history.db` in the same directory as the main SQLite database | SQLAlchemy URL of the separate **history database** (historical analytics metrics). Backups include it as `polypress_history.db`, and restore writes it back to the path resolved from this variable, so if you override it, set it identically on every restart and every restore target. Non-SQLite URLs are accepted by the engine, but backup export/restore only handles SQLite files. |
| `POLYPRESS_MAX_BACKUP_MB` | `512` | Maximum size, in megabytes, of a backup `.zip` accepted by the restore **upload** endpoint (`POST /api/admin/backups/restore`). Larger uploads are rejected with HTTP 413 while streaming, so raise it only if your legitimate backups exceed 512 MB (e.g. large uploaded branding assets). It does not limit backups created by the scheduler or export. |
| `POLYPRESS_OIDC_REQUIRE_EMAIL_VERIFIED` | unset (falls back to the **Require Verified Email Claim** toggle in Global Host Settings, which is **off by default**) | **Security-relevant.** `true`/`1`/`yes` forces the OIDC callback to reject any login whose userinfo does not contain `email_verified: true`; `false`/`0`/`no` forces it off; any other value defers to the admin toggle. The environment variable always overrides the toggle. |

### 🔐 Why `POLYPRESS_OIDC_REQUIRE_EMAIL_VERIFIED` matters

PolyPress identifies OIDC users **by their email address**: a successful login is matched case-insensitively to an existing non-local PolyPress user with that email (inheriting their role and tenants), or a new user/tenant is auto-provisioned from the email's domain. If your identity provider lets people register or change their email **without verifying it**, an attacker could sign in with an unverified claim for someone else's address and be treated as that person (account takeover), or slip past the allowed-domain list.

*   Set `POLYPRESS_OIDC_REQUIRE_EMAIL_VERIFIED=true` (recommended for any provider that allows self-registration, such as social/public IdPs, or whenever you are unsure).
*   Make sure your provider actually returns `email_verified` in the **userinfo endpoint** response; when enforcement is on, a missing claim is treated as "not verified" and the login is refused with `error=email_not_verified`.
*   Leaving it off is only reasonable when your provider is a closed directory (e.g. Authentik/Keycloak where admins create users and emails are trusted), and you combine it with the **Allowed Domains** list.

## 🧹 Clean Uninstallation
To cleanly stop background services, delete Python virtual environment packages, and optionally purge data folders, run:
```bash
./uninstall.sh
```

## License

Copyright (C) 2026 Tyler Hatfield.

Released under the **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)** — see [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

---

### How this project is built:
_I'm not a classically trained developer. I'm more of a project architect and manager. I work with several AI agents to build out code bases, fix bugs and maintain my projects. I take great care in their design, testing and hardening, though my lack of a traditional software background may show from time to time, so I appreciate all feedback! Everything I post in issues, PRs, emails or chat messages is written directly by me, never an agent._
