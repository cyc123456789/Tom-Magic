"""Fetch MITRE ATT&CK (STIX) and CAR (YAML) from upstream and store in mitre.db.

Sources:
  ATT&CK: https://github.com/mitre-attack/attack-stix-data  (enterprise/ics/mobile)
  CAR:    https://github.com/mitre-attack/car  (analytics/*.yaml)

Used by both scripts/update_mitre.py (cron) and the /api/mitre/update endpoint.
"""
import os
import io
import json
import tarfile
import datetime
import requests
import yaml

from py_cti.config import settings
from py_cti.db import mitre_db

ATTACK_SOURCES = {
    "enterprise": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
    "ics":        "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/ics-attack/ics-attack.json",
    "mobile":     "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/mobile-attack/mobile-attack.json",
}

# Whole-repo tarball from the codeload CDN — no GitHub API, no rate limit
CAR_TARBALL = "https://codeload.github.com/mitre-attack/car/tar.gz/refs/heads/master"

_TIMEOUT = 120


def _token() -> str:
    """GitHub token from .env (settings) or the environment."""
    return (getattr(settings, "github_token", "") or os.environ.get("GITHUB_TOKEN", "")).strip()


def _headers() -> dict:
    h = {"User-Agent": "PY-CTI-updater/1.0", "Accept": "application/vnd.github+json"}
    token = _token()
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ── ATT&CK ──────────────────────────────────────────────────────────────────
def _parse_attack_bundle(bundle: dict, domain: str) -> list[dict]:
    objects = bundle.get("objects", [])

    # Pass 1: index all STIX objects by id
    _ACTOR_TYPES = {"intrusion-set", "malware", "tool", "campaign"}
    coa_by_id: dict[str, dict] = {}        # course-of-action (mitigations)
    actor_by_id: dict[str, dict] = {}      # threat actors / software
    data_src_by_id: dict[str, dict] = {}   # x-mitre-data-source
    data_comp_by_id: dict[str, dict] = {}  # x-mitre-data-component

    # technique rows keyed by STIX id so relationships can reference them
    tech_by_stix: dict[str, dict] = {}

    for obj in objects:
        otype = obj.get("type", "")
        oid = obj.get("id", "")
        if not oid:
            continue
        if otype == "course-of-action":
            coa_by_id[oid] = obj
        elif otype in _ACTOR_TYPES:
            actor_by_id[oid] = obj
        elif otype == "x-mitre-data-source":
            data_src_by_id[oid] = obj
        elif otype == "x-mitre-data-component":
            data_comp_by_id[oid] = obj
        elif otype == "attack-pattern":
            mitre_id, url = "", ""
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    mitre_id = ref.get("external_id", "")
                    url = ref.get("url", "")
                    break
            if not mitre_id:
                continue
            tactics = [
                ph.get("phase_name", "")
                for ph in obj.get("kill_chain_phases", [])
                if ph.get("kill_chain_name", "").startswith("mitre")
            ]
            tech_by_stix[oid] = {
                "mitre_id":        mitre_id,
                "stix_id":         oid,
                "name":            obj.get("name", ""),
                "description":     obj.get("description", "") or "",
                "tactics":         json.dumps(sorted(set(t for t in tactics if t))),
                "platforms":       json.dumps(obj.get("x_mitre_platforms", []) or []),
                "data_sources":    json.dumps(obj.get("x_mitre_data_sources", []) or []),
                "detection":       obj.get("x_mitre_detection", "") or "",
                "domain":          domain,
                "is_subtechnique": 1 if obj.get("x_mitre_is_subtechnique") else 0,
                "parent_id":       mitre_id.split(".")[0] if "." in mitre_id else "",
                "url":             url,
                "version":         obj.get("x_mitre_version", "") or "",
                "deprecated":      1 if (obj.get("x_mitre_deprecated") or obj.get("revoked")) else 0,
                "_mitigations":     [],
                "_procedures":      [],
                "_detection_refs":  [],
            }

    # Pass 2: walk relationships to fill mitigations + procedure examples
    for obj in objects:
        if obj.get("type") != "relationship":
            continue
        rel_type = obj.get("relationship_type", "")
        src = obj.get("source_ref", "")
        tgt = obj.get("target_ref", "")

        if rel_type == "mitigates" and tgt in tech_by_stix and src in coa_by_id:
            coa = coa_by_id[src]
            mit_id = ""
            for ref in coa.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    mit_id = ref.get("external_id", "")
                    break
            tech_by_stix[tgt]["_mitigations"].append({
                "id":          mit_id,
                "name":        coa.get("name", ""),
                "description": obj.get("description") or coa.get("description") or "",
            })

        elif rel_type == "uses" and tgt in tech_by_stix and src in actor_by_id:
            actor = actor_by_id[src]
            desc = (obj.get("description") or "").strip()
            if desc:
                tech_by_stix[tgt]["_procedures"].append({
                    "source_name": actor.get("name", ""),
                    "source_type": actor.get("type", ""),
                    "description": desc,
                })

        elif rel_type == "detects" and tgt in tech_by_stix and src in data_comp_by_id:
            comp = data_comp_by_id[src]
            ds_ref = comp.get("x_mitre_data_source_ref", "")
            ds_name = data_src_by_id.get(ds_ref, {}).get("name", "") if ds_ref else ""
            tech_by_stix[tgt]["_detection_refs"].append({
                "data_source": ds_name,
                "component":   comp.get("name", ""),
                "description": obj.get("description", "") or "",
            })

    # Serialize list fields and remove temporary keys
    rows: list[dict] = []
    for row in tech_by_stix.values():
        row["mitigations"]    = json.dumps(row.pop("_mitigations"))
        row["procedures"]     = json.dumps(row.pop("_procedures"))
        row["detection_refs"] = json.dumps(row.pop("_detection_refs"))
        rows.append(row)
    return rows


def fetch_attack(domains: list[str] | None = None) -> int:
    domains = domains or ["enterprise"]
    by_id: dict[str, dict] = {}
    for domain in domains:
        url = ATTACK_SOURCES.get(domain)
        if not url:
            continue
        resp = requests.get(url, headers=_headers(), timeout=_TIMEOUT)
        resp.raise_for_status()
        for row in _parse_attack_bundle(resp.json(), domain):
            by_id[row["mitre_id"]] = row  # last domain wins on collision
    rows = list(by_id.values())
    mitre_db.replace_techniques(rows)
    mitre_db.set_meta("attack_updated", _now())
    mitre_db.set_meta("attack_count", str(len(rows)))
    return len(rows)


# ── CAR ─────────────────────────────────────────────────────────────────────
def _parse_car_yaml(doc: dict, filename: str) -> dict | None:
    car_id = doc.get("id") or ""
    if not car_id:
        return None
    coverage = []
    for c in doc.get("coverage", []) or []:
        coverage.append({
            "technique": c.get("technique", ""),
            "tactics":   c.get("tactics", []) or [],
            "subtechniques": c.get("subtechniques", []) or [],
            "coverage":  c.get("coverage", ""),
        })
    implementations = []
    for impl in doc.get("implementations", []) or []:
        implementations.append({
            "name": impl.get("name", ""),
            "type": impl.get("type", ""),
            "description": impl.get("description", ""),
            "code": impl.get("code", ""),
        })
    return {
        "car_id":          car_id,
        "title":           doc.get("title", ""),
        "description":     doc.get("description", "") or "",
        "coverage":        json.dumps(coverage),
        "implementations": json.dumps(implementations),
        "platforms":       json.dumps(doc.get("platforms", []) or []),
        "submission_date": str(doc.get("submission_date", "") or ""),
        "url":             f"https://car.mitre.org/analytics/{car_id}",
    }


def fetch_car() -> int:
    # download whole repo as gzipped tarball (codeload CDN), parse in memory
    resp = requests.get(
        CAR_TARBALL,
        headers={"User-Agent": "PY-CTI-updater/1.0"},
        timeout=_TIMEOUT,
    )
    resp.raise_for_status()

    rows: list[dict] = []
    with tarfile.open(fileobj=io.BytesIO(resp.content), mode="r:gz") as tar:
        for member in tar.getmembers():
            # paths look like car-master/analytics/CAR-2013-01-002.yaml
            if not member.isfile():
                continue
            name = member.name
            if "/analytics/" not in name or not name.endswith((".yaml", ".yml")):
                continue
            try:
                fh = tar.extractfile(member)
                if fh is None:
                    continue
                doc = yaml.safe_load(fh.read().decode("utf-8", "replace"))
                if isinstance(doc, dict):
                    parsed = _parse_car_yaml(doc, name)
                    if parsed:
                        rows.append(parsed)
            except (yaml.YAMLError, UnicodeError, tarfile.TarError):
                continue

    mitre_db.replace_car(rows)
    mitre_db.set_meta("car_updated", _now())
    mitre_db.set_meta("car_count", str(len(rows)))
    return len(rows)


def update_all(domains: list[str] | None = None) -> dict:
    mitre_db.init_db()
    result = {"updated_at": _now(), "errors": {}}

    try:
        result["techniques"] = fetch_attack(domains)
    except Exception as e:  # noqa: BLE001
        result["techniques"] = mitre_db.get_stats().get("techniques", 0)
        result["errors"]["attack"] = repr(e)

    try:
        result["car"] = fetch_car()
    except Exception as e:  # noqa: BLE001
        result["car"] = mitre_db.get_stats().get("car", 0)
        result["errors"]["car"] = repr(e)
        mitre_db.set_meta("car_error", repr(e))

    return result
