# PolyPress

<p align="center">
  <img src="branding/logo.png" alt="PolyPress Logo" width="220" />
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
*   **Python**: Version 3.10 or higher.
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

---

## 🧹 Clean Uninstallation
To cleanly stop background services, delete Python virtual environment packages, and optionally purge data folders, run:
```bash
./uninstall.sh
```
