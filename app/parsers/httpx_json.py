"""Parse httpx -json output (JSON lines). Confirms live hosts → asset facts +
a 'live' artifact. Open web port becomes a service on the matching asset."""
import json


def parse(*, output_path=None, text=None, ctx=None):
    if text is None and output_path:
        try:
            with open(output_path, encoding="utf-8", errors="ignore") as f:
                text = f.read()
        except FileNotFoundError:
            return []
    facts = []
    n = 0
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            o = json.loads(line)
        except json.JSONDecodeError:
            continue
        n += 1
        host = o.get("input") or o.get("host") or ""
        if host and "." in host:
            facts.append({"type": "asset", "kind": "subdomain", "value": host.lower(),
                          "source": "httpx", "status": "live"})
    if output_path and n:
        facts.append({"type": "artifact", "path": output_path, "kind": "live", "lines": n})
    return facts
