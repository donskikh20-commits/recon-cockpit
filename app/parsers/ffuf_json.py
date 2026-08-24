"""Parse ffuf -o <file> (JSON). Discovered paths become an artifact; sensitive
paths (.git, .env, backups, admin) are promoted to findings automatically."""
import json
import re

# path pattern -> (severity, label)
_SENSITIVE = [
    (re.compile(r"/\.git(/|$)"), "High", "Exposed .git repository"),
    (re.compile(r"/\.env(/|$)"), "High", "Exposed .env file"),
    (re.compile(r"\.(sql|bak|old|zip|tar|gz)(\?|$)", re.I), "High", "Exposed backup/dump"),
    (re.compile(r"/\.ht(access|passwd)"), "High", "Exposed .htaccess/.htpasswd"),
    (re.compile(r"/(admin|phpmyadmin|wp-admin)(/|$)", re.I), "Low", "Admin interface exposed"),
    (re.compile(r"/(config|backup|dump|private|internal)(/|$)", re.I), "Low", "Sensitive directory exposed"),
]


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
    results = data.get("results", [])
    facts = []
    if output_path:
        facts.append({"type": "artifact", "path": output_path, "kind": "ffuf", "lines": len(results)})
    for r in results:
        url = r.get("url", "")
        for rx, sev, label in _SENSITIVE:
            if rx.search(url):
                facts.append({"type": "finding", "title": f"{label} ({r.get('status')})",
                              "severity": sev, "tool": "ffuf", "location": url})
                break
    return facts
