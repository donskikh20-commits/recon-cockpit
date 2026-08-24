"""Parse sqlmap stdout for a confirmed SQL injection. sqlmap has no clean machine
format for the console run, so we scan the text for its unambiguous markers."""
import re

_VULN = re.compile(r"is vulnerable|identified the following injection point", re.I)
_PARAM = re.compile(r"^Parameter:\s*(.+?)\s*\(", re.M)
_TYPE = re.compile(r"^\s*Type:\s*(.+)$", re.M)
_DBMS = re.compile(r"back-end DBMS:\s*(.+)", re.I)


def parse(*, output_path=None, text=None, ctx=None):
    if text is None and output_path:
        try:
            with open(output_path, encoding="utf-8", errors="ignore") as f:
                text = f.read()
        except FileNotFoundError:
            return []
    text = text or ""
    if not _VULN.search(text):
        return []
    param = (_PARAM.search(text) or [None, None])[1]
    typ = (_TYPE.search(text) or [None, None])[1]
    dbms = _DBMS.search(text)
    title = "SQL injection" + (f" — {typ.strip()}" if typ else "")
    loc = (ctx or {}).get("PARAMURL") or (ctx or {}).get("URL") or ""
    if param:
        loc = f"{loc} (param: {param})".strip()
    return [{"type": "finding", "title": title, "severity": "High", "status": "confirmed",
             "tool": "sqlmap", "class": "sqli", "location": loc}]
