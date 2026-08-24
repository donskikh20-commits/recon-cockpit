"""Parse nuclei -jsonl output (one JSON object per line) into findings."""
import json

_SEV = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low",
        "info": "Info", "unknown": "Info"}


def parse(*, output_path=None, text=None, ctx=None):
    if text is None and output_path:
        try:
            with open(output_path, encoding="utf-8", errors="ignore") as f:
                text = f.read()
        except FileNotFoundError:
            return []
    facts = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            o = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = o.get("info", {})
        name = info.get("name") or o.get("template-id") or "nuclei match"
        sev = _SEV.get(str(info.get("severity", "info")).lower(), "Info")
        loc = o.get("matched-at") or o.get("host") or ""
        facts.append({"type": "finding", "title": name, "severity": sev,
                      "tool": "nuclei", "location": loc})
    return facts
