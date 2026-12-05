# HookSight Repository Overview

## Purpose

HookSight is a full-stack phishing URL detection and cybersecurity-awareness application. It combines static URL heuristics with live DNS, TLS, RDAP, redirect, HTML-form, and optional threat-intelligence checks.

The application has three main areas:

1. A FastAPI backend that analyzes URLs and exposes the API.
2. A SQLite database that stores scans, reports, and quiz attempts.
3. A browser-based interface for scanning, bulk analysis, training, and threat education.

## High-Level Architecture

```text
Browser
  |
  | HTML, CSS, JavaScript, and fetch() requests
  v
frontend/index.html
  |
  | JSON HTTP requests
  v
backend/main.py
  |
  +--> backend/engine/heuristics.py
  +--> backend/engine/network_checks.py
  +--> backend/engine/threat_intel.py
  +--> backend/database.py
         |
         v
       SQLite
```

Uvicorn runs the FastAPI application. FastAPI serves the frontend at `/` and the JSON API under `/api`. The frontend does not contain the detection logic; it sends URLs to the backend and renders the returned analysis.

## Repository Structure

| Path | Responsibility |
 |
|---|---|
| `backend/main.py` | FastAPI application, request models, API routes, score merging |
| `backend/database.py` | SQLite initialization and persistence |
| `backend/engine/heuristics.py` | Local 15-rule URL analysis |
| `backend/engine/network_checks.py` | DNS, TLS, HTTP redirect, and HTML form checks |
| `backend/engine/threat_intel.py` | RDAP and optional threat-intelligence connectors |
| `frontend/index.html` | Complete single-page user interface and browser-side JavaScript |
| `frontend/assets/logo.png` | HookSight logo |
| `tests/test_api.py` | API, heuristic, persistence, and frontend tests |
| `requirements.txt` | Python runtime dependencies |
| `Dockerfile` | Container build instructions |
| `docker-compose.yml` | Container runtime and persistent database configuration |
| `.env.example` | Optional environment variable template |
| `README.md` | Installation and project summary |

## Backend Entry Point

`backend/main.py` creates the FastAPI application and initializes SQLite at startup.

The application serves:

| Endpoint | Method | Purpose |
|---|---|---|
| `/` | GET | Serve `frontend/index.html` |
| `/api/health` | GET | Report API, connector, and database status |
| `/api/scan` | POST | Analyze one URL |
| `/api/scan/bulk` | POST | Analyze up to 100 URLs |
| `/api/history` | GET | List recent scans |
| `/api/history` | DELETE | Clear scan history |
| `/api/report` | POST | Submit a reported URL |
| `/api/reports` | GET | List reported URLs |
| `/api/quiz/submit` | POST | Save a quiz attempt |
| `/api/quiz/stats` | GET | Retrieve aggregate quiz statistics |

Request bodies are validated with Pydantic models. Invalid or missing data may produce FastAPI validation errors, while malformed URLs produce an explicit `400` response.

## Single-URL Scan Flow

The `/api/scan` route follows this sequence:

1. Validate the request and its URL.
2. Call `analyze_url_heuristics()`.
3. If deep scanning is enabled:
   - Run live network checks.
   - Run threat-intelligence checks.
   - Merge the live results into the heuristic result.
4. Save the final result to SQLite.
5. Add the new database ID to the result.
6. Return the JSON result to the browser.

Network and threat-intelligence work are started together with `asyncio.gather()`, allowing the backend to wait on both operations concurrently.

If deep scanning is disabled, the result includes `liveIntel: null`.

## Local Heuristic Engine

`backend/engine/heuristics.py` contains the core offline detection logic.

### URL parsing

The engine:

- Removes surrounding whitespace.
- Adds `http://` when no URL scheme is present.
- Uses `urlparse()` to extract the scheme, hostname, port, path, and query.
- Converts the hostname to lowercase.
- Separates the registrable domain, subdomain, SLD, and TLD.
- Determines whether the hostname is an IP address.

The hard-coded multi-part TLD set recognizes values such as `co.uk`, `co.in`, `com.au`, and `gov.in`.

### 15 heuristic groups

The engine checks:

1. HTTPS versus HTTP
2. Raw IP address hostname
3. Embedded `@` user-information trick
4. Punycode or non-ASCII homograph characters
5. Subdomain brand impersonation
6. Brand typosquatting
7. High-abuse top-level domains
8. URL shortener domains
9. Excessive subdomain depth
10. Hyphen-stuffed domains
11. Urgent or credential-lure keywords
12. Embedded or nested redirect values
13. Non-standard network ports
14. Excessive URL length or hostname/path entropy
15. Heavy numeric substitution or risky file extensions

Brand checks use a local list of known domains and a Levenshtein edit-distance implementation to identify close misspellings. Leetspeak substitutions such as `paypa1` becoming `paypal` are also considered.

### Result scoring

Each triggered rule contributes points. The `categories` dictionary totals risk points by:

- Domain and Identity
- Protocol and Network
- Obfuscation
- Social Engineering

The total is capped at 100:

- `HIGH`: score of 50 or more
- `SUSPICIOUS`: score of 20 through 49
- `SAFE`: score below 20

The result also contains every rule, only triggered rules, category totals, and structural URL details.

## Live Network Inspection

`backend/engine/network_checks.py` performs live checks after the local DNS hostname has been resolved.

### DNS

The DNS check:

- Resolves IPv4 and IPv6 addresses.
- Deduplicates and limits returned addresses.
- Detects private, loopback, link-local, multicast, and reserved ranges.
- Marks a destination as safe to fetch only when every resolved address is public.

This also provides basic protection against Server-Side Request Forgery, or SSRF.

### TLS

For HTTPS URLs, the system opens a TLS connection and attempts standard certificate verification. It extracts:

- Certificate validity
- Issuer
- Expiration date
- Remaining validity days

### HTTP and HTML

The HTTP check:

- Follows up to five redirects.
- Records the redirect chain.
- Reports the final status code.
- Detects a redirect to a domain outside the registrable domain.
- Reads at most 250,000 bytes of HTML.
- Extracts the page title.
- Detects password fields.
- Detects forms that submit to an external domain.

## Threat Intelligence

`backend/engine/threat_intel.py` provides:

- Keyless RDAP domain-age lookup through `rdap.org`
- Google Safe Browsing matching through an optional API key
- VirusTotal URL statistics through an optional API key

The optional variables are defined in `.env.example`:

```text
GOOGLE_SAFE_BROWSING_API_KEY=
VIRUSTOTAL_API_KEY=
HOOKSIGHT_DB_PATH=
```

If an API key is missing, the corresponding connector is reported as unconfigured. RDAP remains available as a keyless check.

Live threat findings add rules and points. A Google Safe Browsing match adds 50 points, while a VirusTotal match adds 45 points. Newly registered domains younger than 30 days add 24 points.

## SQLite Persistence

`backend/database.py` initializes the database and creates these tables:

### `scans`

Stores the URL, registrable domain, score, verdict, deep-scan status, flagged-rule count, complete JSON result, and timestamp.

The complete JSON allows future code to retrieve or extend scan details, while the summary columns support history and health queries.

### `reported_urls`

Stores user-reported URLs, notes, report status, and timestamp.

### `quiz_attempts`

Stores score, question count, best streak, accuracy percentage, and timestamp.

### `blocklist_cache`

Provides a table reserved for future or extended blocklist caching.

The database path comes from `HOOKSIGHT_DB_PATH`. By default, SQLite creates `backend/hooksight.db`.

The Docker Compose configuration instead uses `/app/data/hooksight.db` and mounts `./data` as a persistent volume.

## Frontend

`frontend/index.html` is a single-page application built with:

- Tailwind CSS loaded from a CDN
- Chart.js for the risk gauge and category chart
- Lucide for icons
- Plain browser JavaScript

It contains four interactive sections.

### URL Scanner

The scanner accepts a URL and optionally performs a deep live scan.

After a successful API response, the frontend renders:

- Risk score and `SAFE`, `SUSPICIOUS`, or `HIGH` verdict
- Threat-vector category chart
- URL structural dissection
- Triggered and passed heuristic rules
- DNS, TLS, RDAP, HTTP, Google Safe Browsing, and VirusTotal details
- URL length and entropy telemetry
- Recent database history

Users can report the URL or copy a text summary.

### Bulk Inspector

The bulk inspector submits newline-separated URLs to `/api/scan/bulk`.

It displays:

- Total scanned URLs
- High-risk count
- Suspicious count
- Safe count
- Destination host
- Score and verdict
- Primary triggered indicator

Successful bulk results can be exported as CSV.

### Awareness Quiz

The quiz presents phishing and legitimate examples. Each answer updates:

- Score
- Current streak
- Best streak

At the end, the browser sends the attempt to `/api/quiz/submit`.

### Threat Guide

The threat guide explains URL components such as protocols, subdomains, registrable domains, TLDs, and paths.

## Frontend JavaScript State

The page maintains an in-memory `state` object containing:

- The current scan result
- The active rule filter
- Bulk scan results
- Quiz index and score
- Quiz streak and best streak
- Whether the current quiz question was answered

The JavaScript escapes API and database values before inserting them into HTML, reducing the risk of injecting malformed or user-controlled content into the interface.

## API and Result Shape

A scan result generally contains:

```json
{
  "raw": "input URL",
  "normalized": "URL with an assumed scheme if needed",
  "protocol": "http or https",
  "hostname": "fully parsed hostname",
  "port": "optional port",
  "pathname": "URL path",
  "search": "URL query",
  "hostParts": {},
  "score": 0,
  "verdict": "SAFE",
  "rules": [],
  "flaggedRules": [],
  "categories": {},
  "entropy": 0,
  "length": 0,
  "liveIntel": null
}
```

Live scans replace `liveIntel: null` with a structure containing:

- `network.dns`
- `network.tls`
- `network.http`
- `threat_intel.rdap`
- `threat_intel.google_safe_browsing`
- `threat_intel.virustotal`

## Testing

`tests/test_api.py` uses unittest and FastAPI's `TestClient`.

Tests cover:

- Health endpoint
- Safe URL scanning
- Subdomain spoof detection
- Typosquatting detection
- Bulk scanning and history
- Report and quiz persistence
- Frontend delivery

Tests set `HOOKSIGHT_DB_PATH` to a temporary database before importing the application.

Run tests with:

```bash
python -m unittest discover -s tests -v
```

## Local Development

Create and activate a virtual environment, install dependencies, and start Uvicorn:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn backend.main:app --reload --port 8000
```

Open:

- Application: `http://localhost:8000`
- Interactive API documentation: `http://localhost:8000/docs`

## Docker Deployment

`Dockerfile` uses Python 3.11, installs `requirements.txt`, copies the project, exposes port 8000, and starts Uvicorn.

`docker-compose.yml` builds the image, publishes port 8000, optionally loads `.env`, and stores the SQLite database in `./data`.

Start it with:

```bash
docker compose up --build
```

## Detection Limitations

HookSight is a defensive analysis tool, not a definitive malware or phishing classifier. Results can include false positives and false negatives.

Important limitations include:

- Heuristics rely on a fixed brand and TLD list.
- Multi-part domain parsing is manually maintained.
- Domain age and threat feeds may be unavailable or incomplete.
- JavaScript-rendered pages are not dynamically executed.
- Deep scanning makes live network requests and depends on external services.
- The score is a heuristic indicator, not malware-signature verification.
