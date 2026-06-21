# Tom Magic 🦄

A web-based Cyber Threat Intelligence (CTI) analysis platform that connects **OpenCTI** with a **local LLM** (via LM Studio) to provide AI-assisted threat research.

![Python](https://img.shields.io/badge/Python-3.11%2B-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-green)
![License](https://img.shields.io/badge/License-MIT-lightgrey)

---

## Features

| Module | Description |
|--------|-------------|
| **Dashboard** | Bento-grid overview: recent reports, active threat actors, ATT&CK mini-heatmap, and quick actions |
| **State-Nexus Threats** | Dedicated board for PRC / Russia / DPRK aligned APT groups and their targeting of Taiwan and government/military sectors |
| **Ask AI** | Ask natural-language questions; the system queries OpenCTI in real-time and generates answers with the local LLM |
| **IOC Pivot** | Enter an IP, domain, hash, or URL to retrieve related threat actors, malware, campaigns, and reports |
| **IOC Risk Scoring** | Batch-score IOCs (0–100) with threat-level triage |
| **SIEM Alert Enrichment** | Paste a raw alert (JSON/Syslog/CEF); auto-extract IOCs and enrich against OpenCTI |
| **Graph RAG** | Multi-hop relationship graph (ECharts force layout) from an org/actor/IOC, with an AI intelligence brief |
| **Threat Actor Profile** | Look up or browse all threat actors with full profiles, AI activity summaries, and linked reports |
| **Actor Comparison** | Side-by-side comparison of two actors (TTPs, malware, campaigns, sectors) with a Jaccard similarity score |
| **Activity Timeline** | Chronological view of an actor/campaign: first/last seen, linked campaigns, and report publications |
| **ATT&CK Heatmap** | Tactic/technique distribution indexed in OpenCTI |
| **ATT&CK / CAR Knowledge Base** | Search MITRE ATT&CK techniques and CAR detection analytics pulled from official upstream sources; includes an AI Q&A grounded on the local knowledge base |
| **Hunt Query Generator** | Generate detection rules (Sigma / KQL / YARA / Splunk SPL) — now grounded on ATT&CK technique details **and** CAR analytics from the local knowledge base |
| **CTI Search** | Full-text search across indicators, reports, and threat actors |
| **Query Logs** | Searchable history of all AI queries and hunt generations with response time stats |

- **Command palette**: `Ctrl/⌘ + K` to jump to any feature or look up an IOC / actor instantly
- **Themes**: Dark (cyberpunk/HUD) and Light (clean slate) toggle, persisted locally
- **UI Language**: Traditional Chinese / English toggle
- **LLM Language**: AI responses match the UI language
- **Responsive (RWD)**: Split-pane workspace on desktop, stacked layout on mobile
- **Local-first**: All inference runs on LM Studio — no data sent to cloud APIs

---

## Prerequisites

### 1. Python 3.11 or higher

```bash
python3 --version   # must be 3.11+
```

### 2. OpenCTI instance

A running OpenCTI server (self-hosted or accessible over the network).  
Default in this project: `http://192.168.5.151:8080`

### 3. LM Studio

Download from [lmstudio.ai](https://lmstudio.ai).

> **Important**: Do **not** use Chinese-origin models (Qwen, DeepSeek, etc.).  
> Recommended model: **`meta-llama-3.1-8b-instruct`** (8 B, works on 16 GB RAM)

In LM Studio:
1. Download `meta-llama-3.1-8b-instruct` (or any Llama/Mistral model)
2. Load the model
3. Start the **Local Server** (default port `1234`)

---

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/cyc123456789/tom-magic.git
cd tom-magic
```

### 2. Create a virtual environment

```bash
python3 -m venv .venv
```

Activate it:

| Shell | Command |
|-------|---------|
| bash / zsh | `source .venv/bin/activate` |
| PowerShell | `.venv\Scripts\Activate.ps1` |
| CMD | `.venv\Scripts\activate.bat` |

### 3. Install dependencies

```bash
pip install -e .
```

Or install from `pyproject.toml` directly:

```bash
pip install fastapi "uvicorn[standard]" jinja2 python-multipart \
    pycti langchain langchain-openai langchain-community \
    chromadb sentence-transformers python-dotenv httpx pydantic-settings
```

### 4. Configure environment variables

Copy the example and fill in your values:

```bash
cp .env.example .env
```

Edit `.env`:

```env
# OpenCTI
OPENCTI_URL=http://<your-opencti-host>:8080
OPENCTI_TOKEN=<your-opencti-api-token>

# LM Studio (local OpenAI-compatible server)
LMSTUDIO_BASE_URL=http://localhost:1234/v1
LMSTUDIO_MODEL=meta-llama-3.1-8b-instruct

# GitHub token (optional) — raises API rate limits when updating
# the MITRE ATT&CK / CAR knowledge base. No scopes required (public data).
GITHUB_TOKEN=

# App
APP_HOST=0.0.0.0
APP_PORT=8000
APP_DEBUG=true
```

**How to get your OpenCTI token:**  
Log in to OpenCTI → Profile (top right) → API Access → copy the token.

**How to get a GitHub token (optional):**  
GitHub → Settings → Developer settings → Personal access tokens → *Generate new token (classic)*. **Leave all scopes unchecked** — ATT&CK and CAR are public, the token only lifts the anonymous rate limit (60 → 5000 req/hr). Paste it after `GITHUB_TOKEN=`.

---

## Running

Make sure the virtual environment is activated and LM Studio is running, then:

```bash
python -m uvicorn py_cti.main:app --host 0.0.0.0 --port 8000
```

Or use the module shortcut:

```bash
python -m py_cti.main
```

Open your browser at `http://localhost:8000`.

> **WSL2 users**: If using mirrored networking mode, the app is accessible at `http://localhost:8000` from Windows directly.  
> To enable mirrored mode, add to `%USERPROFILE%\.wslconfig`:
> ```ini
> [wsl2]
> networkingMode=mirrored
> ```

---

## MITRE ATT&CK / CAR Knowledge Base

The **Knowledge Base** tab queries a local copy of MITRE ATT&CK techniques and
CAR (Cyber Analytics Repository) detection analytics, stored in `data/mitre.db`
(separate from the query-log DB). Data is fetched from official upstream sources:

- **ATT&CK**: `mitre-attack/attack-stix-data` (Enterprise STIX)
- **CAR**: `mitre-attack/car` (analytics YAML, downloaded as a repo tarball — no GitHub API needed)

### Updating the data

**Manually (CLI):**

```bash
.venv/bin/python scripts/update_mitre.py
# include other ATT&CK domains:
.venv/bin/python scripts/update_mitre.py --domains enterprise ics mobile
```

**From the UI:** Knowledge Base tab → **Update data** button.

**Scheduled (cron):** the bundled job refreshes every Monday 03:00 (Asia/Taipei):

```cron
CRON_TZ=Asia/Taipei
0 3 * * 1 cd /home/charles/PY-CTI && .venv/bin/python scripts/update_mitre.py >> data/mitre_update.log 2>&1
```

Install it with `crontab -e` (ensure the `cron` service is running:
`sudo service cron start`). Set `GITHUB_TOKEN` in `.env` to avoid rate limits.

> The **Hunt Query Generator** automatically enriches its prompt with ATT&CK
> technique details and matching CAR analytics for the TTPs you provide, so
> generated rules reuse proven detection logic and cite the relevant
> T-IDs / CAR-IDs.

---

## Project Structure

```
tom-magic/
├── src/py_cti/
│   ├── api/
│   │   └── routes.py          # FastAPI endpoints
│   ├── cti/
│   │   ├── client.py          # OpenCTI query service
│   │   ├── actor.py           # Threat actor profiles
│   │   ├── pivot.py           # IOC pivot analysis
│   │   ├── dashboard.py       # Dashboard overview
│   │   ├── regional.py        # State-nexus threat board
│   │   ├── scoring.py         # IOC risk scoring
│   │   ├── compare.py         # Actor comparison
│   │   ├── attck.py           # ATT&CK heatmap (from OpenCTI)
│   │   ├── graph.py           # Graph RAG traversal
│   │   ├── timeline.py        # Activity timeline
│   │   └── mitre_fetch.py     # Fetch ATT&CK + CAR from upstream
│   ├── llm/
│   │   ├── chain.py           # Ask AI (RAG chain)
│   │   ├── hunt.py            # Hunt generator (ATT&CK + CAR grounded)
│   │   ├── actor_summary.py   # Actor AI summary
│   │   ├── pivot_summary.py   # Pivot AI summary
│   │   ├── graph_summary.py   # Graph AI brief
│   │   ├── alert_extractor.py # SIEM alert IOC extraction
│   │   └── mitre_qa.py        # ATT&CK/CAR knowledge-base Q&A
│   ├── db/
│   │   ├── database.py        # SQLite query logging (logs.db)
│   │   └── mitre_db.py        # SQLite ATT&CK + CAR store (mitre.db)
│   ├── config.py
│   └── main.py                # FastAPI app entry point
├── scripts/
│   └── update_mitre.py        # CLI/cron updater for ATT&CK + CAR
├── web/
│   ├── templates/index.html   # Single-page UI (split-pane workspace)
│   └── static/
│       ├── css/style.css      # Cyberpunk/HUD + light theme
│       └── js/app.js          # UI logic + i18n + command palette
├── data/                      # Auto-created; holds logs.db + mitre.db
├── .env.example
└── pyproject.toml
```

---

## API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/ask` | Ask AI a question `{question, lang}` |
| `GET` | `/api/pivot?ioc=` | IOC pivot analysis |
| `POST` | `/api/pivot/bulk` | Bulk IOC pivot `{iocs}` |
| `POST` | `/api/alert/enrich` | SIEM alert enrichment `{alert_text, lang}` |
| `POST` | `/api/ioc/score` | IOC risk scoring `{iocs}` |
| `POST` | `/api/hunt` | Generate detection rule `{platform, iocs, ttps, context, lang}` |
| `GET` | `/api/actor?name=` | Threat actor profile |
| `GET` | `/api/actors?limit=` | List all threat actors |
| `GET` | `/api/actor/summary?name=&lang=` | AI-generated actor summary |
| `POST` | `/api/actor/compare` | Compare two actors `{actor_a, actor_b}` |
| `GET` | `/api/timeline?name=` | Activity timeline for an actor/campaign |
| `POST` | `/api/graph` | Build relationship graph `{query, depth, max_nodes}` |
| `POST` | `/api/graph/summary` | AI brief for a graph `{graph, lang}` |
| `GET` | `/api/dashboard` | Dashboard overview |
| `GET` | `/api/regional` | State-nexus threat board |
| `GET` | `/api/attck/heatmap` | ATT&CK heatmap (from OpenCTI) |
| `GET` | `/api/report?id=` | Report detail |
| `GET` | `/api/search?q=&type=` | Full-text CTI search |
| `GET` | `/api/mitre/stats` | Knowledge-base counts + last-updated |
| `GET` | `/api/mitre/attack?q=&tactic=` | Search ATT&CK techniques |
| `GET` | `/api/mitre/attack/{mitre_id}` | ATT&CK technique detail |
| `GET` | `/api/mitre/car?q=` | Search CAR analytics |
| `GET` | `/api/mitre/car/{car_id}` | CAR analytic detail |
| `POST` | `/api/mitre/update` | Fetch latest ATT&CK + CAR from upstream |
| `POST` | `/api/mitre/ask` | AI Q&A over the ATT&CK/CAR knowledge base `{question, lang}` |
| `GET` | `/api/logs/ask` | Ask AI query history |
| `GET` | `/api/logs/hunt` | Hunt query history |
| `GET` | `/api/logs/stats` | Usage statistics |

---

## Environment Variables Reference

| Variable | Default | Description |
|----------|---------|-------------|
| `OPENCTI_URL` | — | OpenCTI server URL |
| `OPENCTI_TOKEN` | — | OpenCTI API token |
| `LMSTUDIO_BASE_URL` | `http://localhost:1234/v1` | LM Studio server URL |
| `LMSTUDIO_MODEL` | `meta-llama-3.1-8b-instruct` | Model ID loaded in LM Studio |
| `GITHUB_TOKEN` | _(empty)_ | Optional GitHub token to lift API rate limits for MITRE updates (no scopes needed) |
| `APP_HOST` | `0.0.0.0` | Bind address |
| `APP_PORT` | `8000` | Listen port |
| `APP_DEBUG` | `true` | Enable auto-reload |

---

## Troubleshooting

**LM Studio loads the wrong model**  
In LM Studio → My Models, select the correct model and click **Load**. Verify it is loaded before starting the server.

**Queries time out**  
The default LLM timeout is 180 seconds. If your hardware is slow, increase `timeout=` in `src/py_cti/llm/chain.py` and `hunt.py`.

**OpenCTI connection refused**  
Check that `OPENCTI_URL` is reachable from the machine running Tom Magic. For VMware bridged networks, use the VM's IP address directly.

**`ModuleNotFoundError: No module named 'py_cti'`**  
Make sure the virtual environment is activated and you ran `pip install -e .`.

**Knowledge Base tab is empty**  
Run `.venv/bin/python scripts/update_mitre.py` (or click **Update data**) to populate `data/mitre.db`.

**MITRE update hits a GitHub rate limit**  
Set `GITHUB_TOKEN` in `.env`. CAR is downloaded via the codeload CDN (no API limit); the token mainly benefits ATT&CK fetches and high-frequency updates.

---

## Tech Stack

- **Backend**: FastAPI + Uvicorn
- **LLM**: LangChain + LM Studio (OpenAI-compatible local API)
- **CTI**: pycti (OpenCTI Python client)
- **Threat data**: MITRE ATT&CK (STIX) + CAR analytics (YAML), cached in SQLite
- **Database**: SQLite — `logs.db` (query logging) + `mitre.db` (ATT&CK/CAR), auto-created
- **Frontend**: Vanilla JS, dark/light themes, command palette, responsive split-pane
- **Graphs**: Apache ECharts (force-directed relationship graphs)
- **Markdown**: marked.js v12 + highlight.js 11.9
