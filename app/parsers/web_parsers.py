"""Web-fan-out parsers for the unified engine (Phase 2).

classify_params — the params dead-end fix: a param-URL list → per-class routing vars
                  (SQLI_URL/XSS_URL/LFI_URL/SSRF_URL/IDOR_URL) + param observations.
arjun_params    — arjun output → hidden-param observations.
sqlmap_loot     — sqlmap --dump output → loot (hashes/creds).
whatweb_tech    — whatweb --log-json → tech/cms observations.
dig_dns         — dig NS/MX/TXT dump → dns observations.
gau_urls        — a harvested URL list → an 'urls' artifact.
lfi_ffuf        — ffuf LFI-fuzz json → an LFI finding when a traversal matched.
"""
import json
import re
from pathlib import Path
from urllib.parse import parse_qs, urlparse

# ── param-name → routing class (order = priority; a URL may land in several) ──
_CLASS_NAMES = {
    "lfi":  {"file", "page", "include", "path", "doc", "document", "template", "folder",
             "dir", "download", "read", "load", "view", "lang", "locale", "pg"},
    "ssrf": {"url", "uri", "link", "next", "redirect", "return", "dest", "destination",
             "img", "image", "feed", "host", "domain", "callback", "webhook", "to", "out", "site"},
    "xss":  {"q", "s", "search", "query", "keyword", "name", "message", "comment", "text",
             "title", "content", "feedback", "term", "kw"},
    "sqli": {"id", "uid", "user", "userid", "user_id", "account", "order", "invoice", "cat",
             "category", "pid", "item", "product", "num", "no", "key", "gid", "record", "sort"},
    "idor": {"id", "uid", "userid", "user_id", "account", "order", "invoice", "uuid", "doc_id",
             "profile", "number"},
}
_CLASS_ORDER = ["lfi", "ssrf", "xss", "sqli", "idor"]


def _read(output_path, text):
    if text is None and output_path:
        try:
            with open(output_path, encoding="utf-8", errors="ignore") as f:
                return f.read()
        except FileNotFoundError:
            return ""
    return text or ""


def classify_params(*, output_path=None, text=None, ctx=None):
    """URLs with query params → bucket by param name → routing vars + observations."""
    text = _read(output_path, text)
    ctx = ctx or {}
    urls = [ln.strip() for ln in text.splitlines() if ln.strip() and "=" in ln and ln.strip().startswith("http")]
    if not urls:
        return []
    buckets: dict[str, list] = {c: [] for c in _CLASS_ORDER}
    hits: list[tuple] = []   # (class, name, url)
    for url in urls:
        try:
            names = set(parse_qs(urlparse(url).query).keys())
        except ValueError:
            continue
        names = {n.lower() for n in names}
        for cls in _CLASS_ORDER:
            matched = names & _CLASS_NAMES[cls]
            if matched:
                buckets[cls].append(url)
                hits.append((cls, sorted(matched)[0], url))

    facts = []
    first_url = urls[0]
    facts.append({"type": "var", "key": "PARAMURL", "value": first_url, "scope": "target"})
    # write per-class candidate files (best effort) + emit routing vars
    work = ctx.get("WORK")
    for cls in _CLASS_ORDER:
        b = buckets[cls]
        if not b:
            continue
        facts.append({"type": "var", "key": f"{cls.upper()}_URL", "value": b[0], "scope": "target"})
        if work:
            try:
                Path(work).expanduser().mkdir(parents=True, exist_ok=True)
                (Path(work).expanduser() / f"cand-{cls}.txt").write_text("\n".join(b) + "\n")
            except OSError:
                pass
    # SQLi is the safe default probe: if no explicit sqli-named param, still offer it
    if not buckets["sqli"]:
        facts.append({"type": "var", "key": "SQLI_URL", "value": first_url, "scope": "target"})
    # observations (one per distinct class/name/url) for the record + graph
    seen = set()
    for cls, name, url in hits:
        k = (cls, name, url)
        if k in seen:
            continue
        seen.add(k)
        facts.append({"type": "observation", "kind": "param", "name": name, "value": url,
                      "class": cls, "source": "classify"})
    return facts


def arjun_params(*, output_path=None, text=None, ctx=None):
    """arjun -oT output (one discovered param per line, or a URL?params= summary)."""
    text = _read(output_path, text)
    ctx = ctx or {}
    facts = []
    for ln in text.splitlines():
        ln = ln.strip()
        if not ln:
            continue
        # arjun text output lines look like: "Parameters found: id, debug, page"
        m = re.search(r"[Pp]arameters?\s+found[:\s]+(.+)", ln)
        cands = m.group(1) if m else (ln if re.fullmatch(r"[a-zA-Z0-9_,\s]+", ln) else "")
        for name in re.split(r"[,\s]+", cands):
            name = name.strip().lower()
            if name and len(name) <= 40:
                facts.append({"type": "observation", "kind": "param", "name": name,
                              "value": ctx.get("URL", ""), "class": "hidden", "source": "arjun"})
    return facts


_HASH_RX = re.compile(r"\b([a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})\b", re.I)
# sqlmap dump table rows: | admin | 5f4dcc3b5aa765d61d8327deb882cf99 |
_ROW_RX = re.compile(r"\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|")


def sqlmap_loot(*, output_path=None, text=None, ctx=None):
    """Extract credential rows / hashes from a sqlmap --dump. Best-effort, generic."""
    text = _read(output_path, text)
    facts = []
    seen = set()
    for line in text.splitlines():
        h = _HASH_RX.search(line)
        if not h:
            continue
        secret = h.group(1)
        if secret in seen:
            continue
        seen.add(secret)
        user = None
        row = _ROW_RX.search(line)
        if row:
            a, b = row.group(1).strip(), row.group(2).strip()
            user = a if b == secret or secret in b else (b if a == secret else a)
            if user == secret:
                user = None
        facts.append({"type": "loot", "kind": "hash", "username": user, "secret": secret,
                      "service": "web", "location": (ctx or {}).get("SQLI_URL") or (ctx or {}).get("PARAMURL"),
                      "source": "sqlmap"})
    if facts:
        facts.append({"type": "finding", "title": f"SQLi data dump ({len(facts)} hashes)",
                      "severity": "Critical", "status": "confirmed", "tool": "sqlmap",
                      "class": "sqli", "location": (ctx or {}).get("SQLI_URL") or ""})
    return facts


def whatweb_tech(*, output_path=None, text=None, ctx=None):
    """whatweb --log-json → tech/cms observations (product [+ version])."""
    text = _read(output_path, text)
    try:
        data = json.loads(text or "[]")
    except json.JSONDecodeError:
        # whatweb can emit one JSON object per line
        data = []
        for ln in text.splitlines():
            try:
                data.append(json.loads(ln))
            except json.JSONDecodeError:
                continue
    if isinstance(data, dict):
        data = [data]
    _CMS = {"WordPress", "Joomla", "Drupal", "Magento", "Bitrix"}
    facts = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        plugins = entry.get("plugins") or {}
        for name, meta in plugins.items():
            version = ""
            if isinstance(meta, dict):
                v = meta.get("version")
                version = (v[0] if isinstance(v, list) and v else v) or ""
            kind = "cms" if name in _CMS else "tech"
            facts.append({"type": "observation", "kind": kind, "name": name,
                          "value": str(version), "source": "whatweb"})
    return facts


def dig_dns(*, output_path=None, text=None, ctx=None):
    """Parse the NS/MX/TXT dump written by the dns-records step into dns observations."""
    text = _read(output_path, text)
    facts = []
    rr = None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("#"):
            rr = line.lstrip("# ").upper() or rr
            continue
        if not line or not rr:
            continue
        facts.append({"type": "observation", "kind": "dns", "name": rr, "value": line[:200],
                      "source": "dig"})
    if output_path:
        facts.append({"type": "artifact", "path": output_path, "kind": "dns",
                      "lines": sum(1 for f in facts if f["type"] == "observation")})
    return facts


def gau_urls(*, output_path=None, text=None, ctx=None):
    """A harvested URL corpus → an 'urls' artifact (feeds the params fan-out)."""
    if not output_path:
        return []
    try:
        with open(output_path, encoding="utf-8", errors="ignore") as f:
            n = sum(1 for ln in f if ln.strip())
    except FileNotFoundError:
        return []
    if not n:
        return []
    return [{"type": "artifact", "path": output_path, "kind": "urls", "lines": n}]


def lfi_ffuf(*, output_path=None, text=None, ctx=None):
    """ffuf LFI-fuzz json: any matched result (matcher was root:.*:0:0:) = LFI confirmed."""
    text = _read(output_path, text)
    try:
        data = json.loads(text or "{}")
    except json.JSONDecodeError:
        return []
    results = data.get("results", [])
    if not results:
        return []
    loc = (ctx or {}).get("LFI_URL") or (results[0].get("url") if results else "")
    return [{"type": "finding", "title": "Local File Inclusion / path traversal",
             "severity": "High", "status": "confirmed", "tool": "ffuf", "class": "lfi",
             "location": loc}]
