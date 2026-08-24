"""Parse dalfox --format json output (a JSON array of PoC objects) into XSS findings."""
import json

_SEV = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"}


def parse(*, output_path=None, text=None, ctx=None):
    if text is None and output_path:
        try:
            with open(output_path, encoding="utf-8", errors="ignore") as f:
                text = f.read()
        except FileNotFoundError:
            return []
    text = (text or "").strip()
    if not text:
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        # dalfox can also emit one JSON object per line
        data = []
        for line in text.splitlines():
            try:
                data.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    if isinstance(data, dict):
        data = [data]
    facts = []
    for o in data:
        if not isinstance(o, dict):
            continue
        param = o.get("param") or ""
        sev = _SEV.get(str(o.get("severity", "medium")).lower(), "Medium")
        loc = o.get("poc") or o.get("data") or (ctx or {}).get("PARAMURL") or ""
        kind = o.get("inject_type") or o.get("type") or "reflected"
        facts.append({"type": "finding", "title": f"XSS ({kind})" + (f" — {param}" if param else ""),
                      "severity": sev, "status": "confirmed", "tool": "dalfox",
                      "class": "xss", "location": loc})
    return facts
