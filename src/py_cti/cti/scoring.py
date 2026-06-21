from py_cti.cti.pivot import PivotService


def _calc_score(pivot: dict) -> tuple[int, str]:
    """Calculate a risk score and level from a pivot result."""
    if not pivot.get("found"):
        return 0, "unknown"

    score = 20  # base for found

    # +15 per threat_actor, max 45
    actor_bonus = min(len(pivot.get("threat_actors") or []) * 15, 45)
    score += actor_bonus

    # +10 per campaign, max 20
    campaign_bonus = min(len(pivot.get("campaigns") or []) * 10, 20)
    score += campaign_bonus

    # +8 per malware, max 16
    malware_bonus = min(len(pivot.get("malware") or []) * 8, 16)
    score += malware_bonus

    # +3 per report, max 9
    report_bonus = min(len(pivot.get("reports") or []) * 3, 9)
    score += report_bonus

    # +5 if has labels
    if pivot.get("labels"):
        score += 5

    # +2 per related_ioc, max 8
    related_bonus = min(len(pivot.get("related_iocs") or []) * 2, 8)
    score += related_bonus

    score = min(score, 100)

    if score >= 80:
        risk = "critical"
    elif score >= 60:
        risk = "high"
    elif score >= 35:
        risk = "medium"
    else:
        risk = "low"

    return score, risk


class ScoringService:
    def score_iocs(self, iocs: list[str]) -> list[dict]:
        svc = PivotService()
        results = []

        for ioc in iocs[:20]:
            ioc = ioc.strip()
            if not ioc:
                continue
            try:
                pivot = svc.pivot(ioc)
            except Exception:
                pivot = {"ioc": ioc, "type": "Unknown", "found": False}

            score, risk = _calc_score(pivot)
            results.append({**pivot, "score": score, "risk": risk})

        return results
