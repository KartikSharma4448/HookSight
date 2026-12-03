# HookSight — Full-Stack Phishing URL Detection & Awareness System

**HookSight** ("Spot the hook before you bite") is a full-stack cybersecurity workbench built with **FastAPI**, **SQLite**, and a modern **Obsidian & Stone** web interface.

## Features

- **15-Rule Lexical & Structural Engine** (`backend/engine/heuristics.py`): Detects typosquatting (Levenshtein edit distance + leet-speak normalization), subdomain brand spoofing, IDN punycode (`xn--`), raw IP hostnames, `@` authority tricks, risky TLDs, URL shorteners, non-standard ports, open redirects, Shannon entropy, and credential-lure keywords.
- **Live Server Intelligence** (`backend/engine/network_checks.py`):
  - Live DNS resolution with SSRF protection (blocks private/loopback IP ranges).
  - Live TLS/SSL certificate validation, issuer extraction, and expiry countdown.
  - Safe HTTP redirect chain tracking and HTML credential-form external-submission detection.
- **Threat Intelligence & Domain Age** (`backend/engine/threat_intel.py`):
  - **Keyless RDAP** domain registration age lookup (flags newly registered domains < 30 days).
  - Optional **Google Safe Browsing v4** and **VirusTotal v3** connectors via `.env`.
- **SQLite Persistence** (`backend/database.py`): Stores scan history, submitted phishing reports, and Awareness Quiz telemetry.
- **Interactive Modules**: Single URL Scanner, Bulk Batch Inspector (with CSV export), Spot-the-Hook Awareness Quiz, and URL Anatomy Lab.

## Quick Start (Local)

```bash
# 1. Create and activate a virtual environment
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. (Optional) Configure Google Safe Browsing / VirusTotal keys
cp .env.example .env

# 4. Run the full-stack server
uvicorn backend.main:app --reload --port 8000
```

Open **http://localhost:8000** in your browser (interactive API docs at **http://localhost:8000/docs**).

## Quick Start (Docker)

```bash
docker compose up --build
```

## Run Tests

```bash
python -m unittest discover -s tests -v
```
