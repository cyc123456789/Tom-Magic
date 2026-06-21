from py_cti.cti.actor import ActorService

CATEGORIES = ["ttps", "malware", "tools", "campaigns", "sectors", "countries"]


def _key(item: dict) -> str:
    """Use id if present, otherwise fall back to name as identifier."""
    return item.get("id") or item.get("name", "")


def _index(items: list[dict]) -> dict[str, dict]:
    """Build a {key: item} dict for quick intersection lookups."""
    return {_key(item): item for item in items if _key(item)}


def compare_actors(name_a: str, name_b: str) -> dict:
    svc = ActorService()
    a = svc.get_profile(name_a)
    b = svc.get_profile(name_b)

    if not a.get("found") or not b.get("found"):
        return {"found": False, "actor_a": a, "actor_b": b}

    shared: dict[str, list] = {}
    unique_a: dict[str, list] = {}
    unique_b: dict[str, list] = {}

    total_shared = 0
    total_a = 0
    total_b = 0

    for cat in CATEGORIES:
        items_a = _index(a.get(cat) or [])
        items_b = _index(b.get(cat) or [])

        shared_keys = set(items_a) & set(items_b)
        only_a_keys = set(items_a) - set(items_b)
        only_b_keys = set(items_b) - set(items_a)

        shared[cat] = [items_a[k] for k in shared_keys]
        unique_a[cat] = [items_a[k] for k in only_a_keys]
        unique_b[cat] = [items_b[k] for k in only_b_keys]

        total_shared += len(shared_keys)
        total_a += len(items_a)
        total_b += len(items_b)

    # Jaccard similarity: |A ∩ B| / |A ∪ B|
    union = total_a + total_b - total_shared
    if union > 0:
        similarity = round(total_shared / union * 100)
    else:
        similarity = 0

    return {
        "found": True,
        "actor_a": a,
        "actor_b": b,
        "shared": shared,
        "unique_a": unique_a,
        "unique_b": unique_b,
        "similarity": similarity,
    }
