"""Scope guard — the hard technical barrier for an autonomous-ish tool.
An active/exploit command is refused unless every host it touches is in the allowlist.
This is the difference between a co-pilot and a liability."""
import ipaddress
import re
from dataclasses import dataclass

# tokens that look like an IPv4 address or a hostname
_IPV4 = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")
_HOST = re.compile(r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}")
_URL_HOST = re.compile(r"https?://([^/:\s\"']+)")

# hosts we never block (local testing / loopback)
_ALWAYS_OK = {"localhost", "127.0.0.1", "0.0.0.0", "::1"}

# a bare token ending in one of these is an output/wordlist file, not a target host
_FILE_EXT = {"txt", "json", "jsonl", "xml", "log", "csv", "out", "html", "htm", "js",
             "md", "yaml", "yml", "conf", "ini", "bak", "old", "sql", "zip", "gz",
             "tgz", "tar", "png", "jpg", "pdf", "db", "sqlite", "nmap", "gnmap"}


@dataclass
class ScopeEntry:
    kind: str   # domain | cidr | ip
    value: str


class ScopeGuard:
    def __init__(self, entries):
        self.domains = []
        self.nets = []
        self.ips = set()
        for e in entries:
            kind = e["kind"] if isinstance(e, dict) else e.kind
            value = e["value"] if isinstance(e, dict) else e.value
            if kind == "domain":
                self.domains.append(value.lstrip("*.").lower())
            elif kind == "cidr":
                self.nets.append(ipaddress.ip_network(value, strict=False))
            elif kind == "ip":
                self.ips.add(value)

    # ---- single-host check -------------------------------------------------
    def host_allowed(self, host: str) -> bool:
        host = host.strip().lower().rstrip(".")
        if not host or host in _ALWAYS_OK:
            return True
        try:
            ip = ipaddress.ip_address(host)
            if host in self.ips:
                return True
            return any(ip in net for net in self.nets)
        except ValueError:
            pass  # it's a hostname
        for d in self.domains:
            if host == d or host.endswith("." + d):
                return True
        return False

    # ---- extract every host a command would touch --------------------------
    @staticmethod
    def hosts_in(text: str):
        """Token-based extraction: URLs → their host, bare IPs and bare domains →
        themselves. Filesystem paths (anything with '/') and output/wordlist files
        (bare token with a file extension) are NOT hosts."""
        found = set()
        for raw in text.split():
            t = raw.strip("\"'`(),;|&<>")
            if not t:
                continue
            if t.startswith(("http://", "https://")):
                m = _URL_HOST.search(t)
                if m:
                    found.add(m.group(1).split(":")[0])
                continue
            if "/" in t or t.startswith(("~", "-")):
                continue  # filesystem path, flag, or wordlist — not a bare host
            host = t.split(":")[0]  # strip :port
            if _IPV4.fullmatch(host):
                found.add(host)
            elif _HOST.fullmatch(host) and host.rsplit(".", 1)[-1].lower() not in _FILE_EXT:
                found.add(host)
        return found

    def check_command(self, cmd: str):
        """Return (allowed: bool, offending: list[str]). Empty offending => allowed."""
        offending = [h for h in self.hosts_in(cmd) if not self.host_allowed(h)]
        return (len(offending) == 0, sorted(offending))


def guard_for(engagement_id: int) -> ScopeGuard:
    from .db import cursor
    with cursor() as c:
        rows = c.execute(
            "SELECT kind, value FROM scope WHERE engagement_id=?", (engagement_id,)
        ).fetchall()
    return ScopeGuard([dict(r) for r in rows])
