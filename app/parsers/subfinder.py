"""Parse subfinder -silent output (one subdomain per line) into asset facts."""


def parse(*, output_path=None, text=None, ctx=None):
    if text is None and output_path:
        try:
            with open(output_path, encoding="utf-8", errors="ignore") as f:
                text = f.read()
        except FileNotFoundError:
            return []
    facts = []
    seen = set()
    for line in (text or "").splitlines():
        host = line.strip().lower()
        if not host or " " in host or host in seen:
            continue
        seen.add(host)
        facts.append({"type": "asset", "kind": "subdomain", "value": host, "source": "subfinder"})
    if facts and output_path:
        facts.append({"type": "artifact", "path": output_path, "kind": "subs", "lines": len(seen)})
    return facts
