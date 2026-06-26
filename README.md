# Tom Magic 🦄

A web-based Cyber Threat Intelligence (CTI) analysis platform that connects **OpenCTI** with a **local LLM** (via LM Studio) to provide AI-assisted threat research.

![Python](https://img.shields.io/badge/Python-3.11%2B-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-green)
![License](https://img.shields.io/badge/License-MIT-lightgrey)

---

## Features

| Module | Description |
|--------|-------------|
| **Ask AI** | Natural-language questions answered with hybrid retrieval — Chroma semantic search + live OpenCTI keyword lookup, merged and deduped before prompting the LLM. Includes an in-panel **Update RAG** button. |
| **Dashboard** | Bento-grid overview: recent reports (sorted by published date), active threat actors, ATT&CK mini-heatmap, and quick actions |
| **State-Nexus Threats** | Dedicated board for PRC / Russia / DPRK aligned APT groups targeting Taiwan and government/military sectors. Taiwan reports sorted by published date. |
| **IOC Pivot** | Enter an IP, domain, hash, or URL to retrieve related threat actors, malware, campaigns, and reports |
| **IOC Risk Scoring** | Batch-score IOCs (0–100) with threat-level triage |
| **SIEM Alert Enrichment** | Paste a raw alert (JSON/Syslog/CEF); auto-extract IOCs, enrich against OpenCTI, and ground the triage report in MITRE ATT&CK techniques and CAR detection analytics |
| **Graph RAG** | Multi-hop relationship graph (ECharts force layout) from an org/actor/IOC, with an AI intelligence brief |
| **Threat Actor Profile** | Look up or browse all threat actors with full profiles, AI activity summaries, and linked reports |
| **Actor Comparison** | Side-by-side comparison of two actors (TTPs, malware, campaigns, sectors) with a Jaccard similarity score |
| **Activity Timeline** | Chronological view of an actor/campaign: first/last seen, linked campaigns, and report publications |
| **ATT&CK Heatmap** | Tactic/technique distribution indexed in OpenCTI |
| **ATT&CK / CAR Knowledge Base** | Interactive matrix of 697 non-deprecated MITRE ATT&CK techniques + 102 CAR detection analytics. Cards are collapsible with expandable sub-sections (detection refs, mitigations, procedures). Includes an AI Q&A grounded on the local knowledge base. |
| **Hunt Query Generator** | Generate detection rules (Sigma / KQL / YARA / Splunk SPL / Elastic / QRadar) grounded on ATT&CK technique details and CAR analytics. Hunt log cards render generated rules with syntax highlighting and a one-click copy button. |
| **CTI Search** | Full-text search across indicators, reports, and threat actors |
| **Query Logs** | Three-tab history — **Ask AI**, **Knowledge Base** (MITRE KB queries), and **Hunt Queries** — with response time stats and searchable full-text results |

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

> **Important**: Do **not** use Chinese-origin generative models (Qwen, DeepSeek, etc.).  
> Recommended model: **`google/gemma-3-4b-it`** or **`meta-llama-3.1-8b-instruct`** (works on 16 GB RAM)  
> Embedding model: **`BAAI/bge-m3`** (1024-dim; used for RAG only — no text generation)

In LM Studio:
1. Download a supported model and `BAAI/bge-m3`
2. Load the generative model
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
LMSTUDIO_MODEL=google/gemma-3-4b-it

# Embedding model served by LM Studio (for Ask AI vector store)
LMSTUDIO_EMBED_MODEL=BAAI/bge-m3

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
GitHub → Settings → Developer settings → Personal access tokens → *Generate new token (classic)*. **Leave all scopes unchecked** — ATT&CK and CAR are public, the token only lifts the anonymous rate limit (60 → 5000 req/hr).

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

Open your browser at `http://localhost:8000`. The default landing page is **Ask AI**.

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

- **ATT&CK**: `mitre-attack/attack-stix-data` (Enterprise STIX, 2-pass parse for mitigations / procedures / detection refs)
- **CAR**: `mitre-attack/car` (analytics YAML, downloaded as a repo tarball — no GitHub API needed)

Current stats: **697 active techniques** (858 total, 161 deprecated) + **102 CAR analytics**.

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

> The **Hunt Query Generator** and **SIEM Alert Enrichment** automatically enrich
> their prompts with ATT&CK technique details and matching CAR analytics, so
> generated rules and triage reports cite T-IDs / CAR-IDs and include proven
> detection logic and mitigations.

---

## Ask AI — RAG Vector Store

**Ask AI** uses hybrid retrieval: semantic search over a Chroma vector store
(embedded with `BAAI/bge-m3`) **plus** a live OpenCTI keyword search as a
fallback. Results are merged, deduped by entity ID, and capped at 10 items
before being sent to the LLM. Only Ask AI uses this store — other AI features
query OpenCTI or `mitre.db` directly.

### Populating / refreshing the store

**From the UI:** Ask AI panel → **Update RAG** button (calls `/api/rag/refresh`).

**CLI:**

```bash
# refresh common CTI topics (upserts by entity id — safe to re-run)
.venv/bin/python scripts/refresh_rag.py
# custom topics:
.venv/bin/python scripts/refresh_rag.py --topics ransomware "supply chain" APT41
```

**When to refresh:**
- First-time setup (empty store)
- After **changing the embedding model** — wipe and rebuild: `rm -rf data/chroma` then re-run
- When OpenCTI has new reports/indicators/actors you want Ask AI to retrieve semantically

**Scheduled (cron):** refreshes daily at 04:00 (Asia/Taipei):

```cron
CRON_TZ=Asia/Taipei
0 4 * * * cd /home/charles/PY-CTI && .venv/bin/python scripts/refresh_rag.py >> data/rag_refresh.log 2>&1
```

> ⚠️ The embedding model defines the vector dimension (`bge-m3` = 1024).
> Switching models **requires** wiping `data/chroma` and re-ingesting,
> or Chroma will raise a dimension-mismatch error.

---

## SIEM Alert Enrichment — MITRE Grounding

When enriching a SIEM alert, the pipeline runs three steps before prompting the LLM:

1. **IOC extraction** — LLM extracts public IPs, domains, hashes, URLs from the raw alert
2. **OpenCTI pivot** — each IOC is pivoted against OpenCTI for threat actors, malware, campaigns
3. **MITRE ATT&CK + CAR lookup**:
   - Explicit `T####` / `T####.###` IDs found in the alert text are resolved directly to technique details (tactics, mitigations)
   - Technical keywords (CamelCase tool names, `.exe` references, ALLCAPS acronyms) are searched against `mitre.db` — name matches rank before description matches
   - CAR analytics are searched by the same keywords

The resulting triage report includes **Risk Level**, **Key Findings**, **ATT&CK Mapping**, and **Recommended Actions** that reference relevant CAR analytics and mitigations.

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
│   │   ├── dashboard.py       # Dashboard overview (reports sorted by published)
│   │   ├── regional.py        # State-nexus threat board
│   │   ├── scoring.py         # IOC risk scoring
│   │   ├── compare.py         # Actor comparison
│   │   ├── attck.py           # ATT&CK heatmap (from OpenCTI)
│   │   ├── graph.py           # Graph RAG traversal
│   │   ├── timeline.py        # Activity timeline
│   │   └── mitre_fetch.py     # Fetch ATT&CK + CAR from upstream (2-pass STIX)
│   ├── llm/
│   │   ├── chain.py           # Ask AI (hybrid RAG chain)
│   │   ├── hunt.py            # Hunt generator (ATT&CK + CAR grounded)
│   │   ├── actor_summary.py   # Actor AI summary
│   │   ├── pivot_summary.py   # Pivot AI summary
│   │   ├── graph_summary.py   # Graph AI brief
│   │   ├── alert_extractor.py # SIEM alert IOC extraction + MITRE/CAR grounding
│   │   └── mitre_qa.py        # ATT&CK/CAR knowledge-base Q&A
│   ├── db/
│   │   ├── database.py        # SQLite query logging (logs.db) — Ask AI + MITRE KB separated
│   │   └── mitre_db.py        # SQLite ATT&CK + CAR store (mitre.db)
│   ├── config.py
│   └── main.py                # FastAPI app entry point
├── scripts/
│   ├── update_mitre.py        # CLI/cron updater for ATT&CK + CAR
│   └── refresh_rag.py         # CLI/cron refresh of the Ask-AI vector store
├── web/
│   ├── templates/index.html   # Single-page UI (split-pane workspace)
│   └── static/
│       ├── css/style.css      # Cyberpunk/HUD + light theme (full MITRE matrix theming)
│       └── js/app.js          # UI logic + i18n + command palette
├── data/                      # Auto-created; holds logs.db + mitre.db + chroma/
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
| `GET` | `/api/mitre/matrix` | Full ATT&CK matrix (tactics + techniques, non-deprecated) |
| `GET` | `/api/mitre/attack?q=&tactic=` | Search ATT&CK techniques |
| `GET` | `/api/mitre/attack/{mitre_id}` | ATT&CK technique detail |
| `GET` | `/api/mitre/car?q=` | Search CAR analytics |
| `GET` | `/api/mitre/car/{car_id}` | CAR analytic detail |
| `POST` | `/api/mitre/update` | Fetch latest ATT&CK + CAR from upstream |
| `POST` | `/api/mitre/ask` | AI Q&A over the ATT&CK/CAR knowledge base `{question, lang}` |
| `POST` | `/api/mitre/ask-log` | Log a MITRE KB query to ask_logs `{question, answer, sources, elapsed_ms}` |
| `POST` | `/api/rag/refresh` | Re-ingest common CTI topics into the Chroma vector store |
| `GET` | `/api/logs/ask` | Ask AI query history (excludes MITRE KB queries) |
| `GET` | `/api/logs/mitre` | MITRE KB query history |
| `GET` | `/api/logs/hunt` | Hunt query history |
| `GET` | `/api/logs/stats` | Usage statistics (ask_count, mitre_count, hunt_count) |

---

## Environment Variables Reference

| Variable | Default | Description |
|----------|---------|-------------|
| `OPENCTI_URL` | — | OpenCTI server URL |
| `OPENCTI_TOKEN` | — | OpenCTI API token |
| `LMSTUDIO_BASE_URL` | `http://localhost:1234/v1` | LM Studio server URL |
| `LMSTUDIO_MODEL` | `google/gemma-3-4b-it` | Generative model ID loaded in LM Studio |
| `LMSTUDIO_EMBED_MODEL` | `BAAI/bge-m3` | Embedding model (1024-dim) for Chroma RAG |
| `GITHUB_TOKEN` | _(empty)_ | Optional GitHub token to lift API rate limits for MITRE updates (no scopes needed) |
| `APP_HOST` | `0.0.0.0` | Bind address |
| `APP_PORT` | `8000` | Listen port |
| `APP_DEBUG` | `true` | Enable auto-reload |

---

## Troubleshooting

**LM Studio loads the wrong model**  
In LM Studio → My Models, select the correct model and click **Load**. Verify it is loaded before starting the server.

**Queries time out**  
The default LLM timeout is 120–180 seconds. If your hardware is slow, increase `timeout=` in `src/py_cti/llm/chain.py`, `hunt.py`, and `alert_extractor.py`.

**OpenCTI connection refused**  
Check that `OPENCTI_URL` is reachable from the machine running Tom Magic. For VMware bridged networks, use the VM's IP address directly.

**`ModuleNotFoundError: No module named 'py_cti'`**  
Make sure the virtual environment is activated and you ran `pip install -e .`.

**Knowledge Base tab is empty**  
Run `.venv/bin/python scripts/update_mitre.py` (or click **Update data**) to populate `data/mitre.db`.

**Ask AI returns no context**  
Run `.venv/bin/python scripts/refresh_rag.py` or click **Update RAG** in the Ask AI panel to populate the Chroma vector store.

**Chroma dimension mismatch error**  
The embedding model was changed after the store was built. Delete `data/chroma/` and re-run `refresh_rag.py`.

**MITRE update hits a GitHub rate limit**  
Set `GITHUB_TOKEN` in `.env`. CAR is downloaded via the codeload CDN (no API limit); the token mainly benefits ATT&CK fetches.

---

## Tech Stack

- **Backend**: FastAPI + Uvicorn
- **LLM**: LangChain + LM Studio (OpenAI-compatible local API)
- **CTI**: pycti (OpenCTI Python client)
- **Threat data**: MITRE ATT&CK (STIX, 2-pass) + CAR analytics (YAML), cached in SQLite
- **Vector store**: ChromaDB + BAAI/bge-m3 embeddings (1024-dim)
- **Database**: SQLite — `logs.db` (Ask AI + MITRE KB + hunt logs) + `mitre.db` (ATT&CK/CAR), auto-created
- **Frontend**: Vanilla JS, dark/light themes, command palette, responsive split-pane, marked.js + highlight.js
- **Graphs**: Apache ECharts (force-directed relationship graphs)
