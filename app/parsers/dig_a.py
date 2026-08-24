"""Parse `dig +short A $DOMAIN` — first A record becomes the target's $IP.
Demonstrates recon output flowing straight back into a session variable."""
import re

_IPV4 = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def parse(*, output_path=None, text=None, ctx=None):
    if text is None and output_path:
        try:
            with open(output_path, encoding="utf-8", errors="ignore") as f:
                text = f.read()
        except FileNotFoundError:
            return []
    for line in (text or "").splitlines():
        ip = line.strip()
        if _IPV4.match(ip):
            # the IP becomes $IP, and is auto-authorized in scope (it hosts an in-scope domain)
            return [{"type": "var", "key": "IP", "value": ip, "scope": "target"},
                    {"type": "scope", "kind": "ip", "value": ip}]
    return []
