from pycti import OpenCTIApiClient
from py_cti.config import settings

TACTIC_ORDER = [
    "reconnaissance",
    "resource-development",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
]

TACTIC_DISPLAY = {
    "reconnaissance": "Reconnaissance",
    "resource-development": "Resource Dev",
    "initial-access": "Initial Access",
    "execution": "Execution",
    "persistence": "Persistence",
    "privilege-escalation": "Priv Escalation",
    "defense-evasion": "Defense Evasion",
    "credential-access": "Credential Access",
    "discovery": "Discovery",
    "lateral-movement": "Lateral Movement",
    "collection": "Collection",
    "command-and-control": "C2",
    "exfiltration": "Exfiltration",
    "impact": "Impact",
}


class AttckService:
    def __init__(self):
        self.client = OpenCTIApiClient(
            settings.opencti_url, settings.opencti_token, log_level="error"
        )

    def get_heatmap(self) -> dict:
        tactic_map: dict[str, list[dict]] = {}

        try:
            patterns = self.client.attack_pattern.list(first=500, getAll=True) or []
        except Exception:
            patterns = []

        for pattern in patterns:
            name = pattern.get("name", "")
            mitre_id = pattern.get("x_mitre_id", "") or ""
            # pycti returns this field in camelCase
            kill_chain_phases = (
                pattern.get("killChainPhases")
                or pattern.get("kill_chain_phases")
                or []
            )
            pattern_id = pattern.get("id", "")

            # a technique can repeat the same tactic across matrix versions
            # (mitre-attack, mitre-attack-v18, …) — dedupe per tactic
            seen_tactics_for_pattern: set[str] = set()

            for phase in kill_chain_phases:
                chain = (phase.get("kill_chain_name") or "").lower()
                # enterprise ATT&CK and its versioned variants
                if not chain.startswith("mitre-attack"):
                    continue
                tactic = phase.get("phase_name", "")
                if not tactic or tactic in seen_tactics_for_pattern:
                    continue
                seen_tactics_for_pattern.add(tactic)

                tactic_map.setdefault(tactic, []).append({
                    "id": pattern_id,
                    "name": name,
                    "mitre_id": mitre_id,
                })

        # Sort techniques within each tactic by mitre_id then name
        for tactic in tactic_map:
            tactic_map[tactic].sort(key=lambda t: (t["mitre_id"], t["name"]))

        # Build ordered result: fixed order first, then extras
        tactics_in_order = []
        seen_tactics = set()

        for tactic in TACTIC_ORDER:
            if tactic in tactic_map:
                techniques = tactic_map[tactic]
                tactics_in_order.append({
                    "tactic": tactic,
                    "display": TACTIC_DISPLAY.get(tactic, tactic),
                    "count": len(techniques),
                    "techniques": techniques,
                })
                seen_tactics.add(tactic)

        # Append any extra tactics not in the fixed order
        for tactic, techniques in tactic_map.items():
            if tactic not in seen_tactics:
                tactics_in_order.append({
                    "tactic": tactic,
                    "display": TACTIC_DISPLAY.get(tactic, tactic),
                    "count": len(techniques),
                    "techniques": techniques,
                })

        total = sum(t["count"] for t in tactics_in_order)
        return {"tactics": tactics_in_order, "total": total}
