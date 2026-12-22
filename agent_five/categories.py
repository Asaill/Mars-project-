"""Project labels from report metadata. Keep separate from observed behaviour."""

# Heuristic family -> category map. Check each family against ANY.RUN / MITRE before using it as ground truth.
CATEGORY = {
    "Ransomware": "stop virlock wannacry locky cerber gandcrab blackmatter conti lockbit phobos dharma teslacrypt".split(),
    "Info stealer": "redline agenttesla formbook loki lokibot snakelogger vidar raccoon azorult zapchast metastealer stealc stormkitty worldwind".split(),
    "RAT": "remcos nanocore asyncrat quasar njrat warzone netwire darkcomet xworm".split(),
    "Loader/Dropper": "amadey smokeloader dofoil guloader gcleaner privateloader emotet".split(),
    "Worm/Botnet": "gamarue allaple vbclone autorun virut phorpiex mirai vobfus berbew".split(),
}
FAM = {f: c for c, fs in CATEGORY.items() for f in fs}


def family_category(raw):
    """Use the same family dictionary as the planner, without importing its CSV."""
    candidates = [("AVClass", raw.get("avclass_detection"))]
    detections = raw.get("detections")
    if isinstance(detections, list):
        candidates.extend(("CAPE", d.get("family")) for d in detections if isinstance(d, dict))
    matches = []
    for source, family in candidates:
        if isinstance(family, str) and family.strip().lower() in FAM:
            name = family.strip()
            matches.append({"category": FAM[name.lower()], "family": name, "source": source})
    if not matches:
        return None
    if len({m["category"] for m in matches}) > 1:
        return {"category": None, "family": "", "source": "Conflicting family categories"}
    return matches[0]
