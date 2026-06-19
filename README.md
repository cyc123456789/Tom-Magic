# Tom Magic 🦄

A web-based Cyber Threat Intelligence (CTI) analysis platform that connects **OpenCTI** with a **local LLM** (via LM Studio) to provide AI-assisted threat research.

![Python](https://img.shields.io/badge/Python-3.11%2B-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-green)
![License](https://img.shields.io/badge/License-MIT-lightgrey)

---

## Features

| Module | Description |
|--------|-------------|
| **Ask AI** | Ask natural-language questions; the system queries OpenCTI in real-time and generates answers with the local LLM |
| **IOC Pivot** | Enter an IP, domain, hash, or URL to retrieve related threat actors, malware, campaigns, and reports |
| **Hunt Query Generator** | Generate detection rules (Sigma / KQL / YARA / Splunk SPL) from IOCs and MITRE ATT&CK TTPs |
| **Threat Actor Profile** | Look up or browse all threat actors with full profiles, AI activity summaries, and linked reports |
| **CTI Search** | Full-text search across indicators, reports, and threat actors |
| **Query Logs** | Searchable history of all AI queries and hunt generations with response time stats |

- **UI Language**: Traditional Chinese / English toggle
- **LLM Language**: AI responses match the UI language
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

# App
APP_HOST=0.0.0.0
APP_PORT=8000
APP_DEBUG=true
```

**How to get your OpenCTI token:**  
Log in to OpenCTI → Profile (top right) → API Access → copy the token.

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

## Project Structure

```
tom-magic/
├── src/py_cti/
│   ├── api/
│   │   └── routes.py          # FastAPI endpoints
│   ├── cti/
│   │   ├── client.py          # OpenCTI query service
│   │   ├── actor.py           # Threat actor profiles
│   │   └── pivot.py           # IOC pivot analysis
│   ├── llm/
│   │   ├── chain.py           # Ask AI (RAG chain)
│   │   ├── hunt.py            # Hunt query generator
│   │   └── actor_summary.py   # Actor AI summary
│   ├── db/
│   │   └── database.py        # SQLite query logging
│   ├── config.py
│   └── main.py                # FastAPI app entry point
├── web/
│   ├── templates/index.html   # Single-page UI
│   └── static/
│       ├── css/style.css      # Google Material Design 3
│       └── js/app.js          # UI logic + i18n
├── data/                      # Auto-created; holds logs.db
├── .env.example
└── pyproject.toml
```

---

## API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/ask` | Ask AI a question `{question, lang}` |
| `GET` | `/api/pivot?ioc=` | IOC pivot analysis |
| `POST` | `/api/hunt` | Generate detection rule `{platform, iocs, ttps, context, lang}` |
| `GET` | `/api/actor?name=` | Threat actor profile |
| `GET` | `/api/actors?limit=` | List all threat actors |
| `GET` | `/api/actor/summary?name=&lang=` | AI-generated actor summary |
| `GET` | `/api/report?id=` | Report detail |
| `GET` | `/api/search?q=&type=` | Full-text CTI search |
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

---

## Tech Stack

- **Backend**: FastAPI + Uvicorn
- **LLM**: LangChain + LM Studio (OpenAI-compatible local API)
- **CTI**: pycti (OpenCTI Python client)
- **Database**: SQLite (query logging, auto-created)
- **Frontend**: Vanilla JS + Google Material Design 3
- **Markdown**: marked.js v12 + highlight.js 11.9
