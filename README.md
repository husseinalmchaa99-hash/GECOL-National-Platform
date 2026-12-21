# GECOL National Platform — independent development prototype

This repository contains the preserved GECOL 0.5 reference UI, a FastAPI/SQLite development backend, an Arabic citizen portal/PWA shell, and a separate administration console. It is **not connected to live GECOL, meter, SMS, payment, or push systems**. Demo consumption values are fixtures, and the optional AI adapter returns an explicit unavailable response unless configured server-side.

Start with the Arabic project overview in [`README_AR.md`](README_AR.md), then follow [`INSTALL_AR.md`](INSTALL_AR.md). Current status, security limitations, research boundaries, and owner-provided dependencies are in `FINAL_REPORT_AR.md`, `SECURITY_REPORT_AR.md`, `RESEARCH_STANDARDS_AR.md`, and `EXTERNAL_DEPENDENCIES_AR.md`.

Run locally with Docker Compose (`docker compose up --build`) or Python. Compose defaults are intentionally development-only and expose OTP codes; never publish those defaults.
