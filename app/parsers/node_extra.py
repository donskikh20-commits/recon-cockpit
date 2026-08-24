"""Small parsers used by graph node-actions.
node_resolve  — dig A output → host asset(s) (a new IP node grown from the domain/sub)
node_paramsfile / node_sensitive — a filtered URL list → an artifact node
"""
import re

_IPV4 = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def node_resolve(*, output_path=None, text=None, ctx=None):
    if text is None and output_path:
        try:
            with open(output_path, encoding="utf-8", errors="ignore") as f:
                text = f.read()
        except FileNotFoundError:
            return []
    facts = []
    for line in (text or "").splitlines():
        ip = line.strip()
        if _IPV4.match(ip):
            facts.append({"type": "asset", "kind": "host", "value": ip, "source": "resolve", "status": "live"})
            facts.append({"type": "scope", "kind": "ip", "value": ip})
    return facts


def _artifact(output_path, kind):
    if not output_path:
        return []
    try:
        with open(output_path, encoding="utf-8", errors="ignore") as f:
            n = sum(1 for line in f if line.strip())
    except FileNotFoundError:
        return []
    if not n:
        return []
    return [{"type": "artifact", "path": output_path, "kind": kind, "lines": n}]


def node_paramsfile(*, output_path=None, text=None, ctx=None):
    return _artifact(output_path, "params")


def node_sensitive(*, output_path=None, text=None, ctx=None):
    return _artifact(output_path, "sensitive")


def node_paramnames(*, output_path=None, text=None, ctx=None):
    return _artifact(output_path, "param-names")
