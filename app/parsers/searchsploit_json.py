"""Parse `searchsploit --json <term>` — matches a found service version against the
local Exploit-DB copy. Each hit becomes an exploit-candidate finding.
This is one instance of the general pattern: a found fact → compared to a knowledge DB
→ concrete next leads."""
import json


def parse(*, output_path=None, text=None, ctx=None):
    if text is None and output_path:
        try:
            with open(output_path, encoding="utf-8", errors="ignore") as f:
                text = f.read()
        except FileNotFoundError:
            return []
    try:
        data = json.loads(text or "{}")
    except json.JSONDecodeError:
        return []
    hits = data.get("RESULTS_EXPLOIT", []) if isinstance(data, dict) else []
    facts = []
    for h in hits[:25]:
        title = h.get("Title") or "exploit"
        path = h.get("Path") or h.get("EDB-ID") or ""
        facts.append({"type": "finding", "title": f"Exploit candidate: {title}",
                      "severity": "Info", "status": "open", "tool": "searchsploit",
                      "location": path})
    return facts
