# Third-Party Notices

**PolyPress** bundles or depends on the following third-party open-source components:

## Vendored Frontend Assets & Icons
- `backend/static/qrcode.min.js` (`davidshimjs/qrcodejs`): **MIT License** — Copyright (c) 2012 davidshimjs.
- **Font Awesome Free** SVG icons (`backend/static/index.html`): **CC BY 4.0 License** (`https://fontawesome.com/license/free`).

## Key Python Dependencies (`backend/requirements.txt`)
- `fastapi`, `pydantic`, `sqlalchemy`, `pyjwt`, `pyotp`, `anyio`: **MIT License**.
- `uvicorn`, `starlette`, `httpx`, `jinja2`, `authlib`, `idna`: **BSD-3-Clause License**.
- `cryptography`: **Apache-2.0 OR BSD-3-Clause**; `python-multipart`, `bcrypt`, `opentelemetry-api`: **Apache-2.0**.
- `certifi`: **MPL-2.0 License**.
- `maxminddb`: **Apache-2.0 License** (optional GeoLite2 `.mmdb` data is supplied by the operator via `POLYPRESS_GEOIP_DB_PATH` or `MAXMIND_LICENSE_KEY` and is governed by MaxMind's GeoLite2 terms).
- Full dependency list is tracked in `backend/requirements.txt`.
