"""Unified rule engine — the single fact→action KB that replaces both web-recon.yaml
and node-actions.yaml (RULE-SCHEMA.md). One rule model, one condition grammar, one
done-set. `pipeline.py` and `node_actions.py` are thin adapters over this module.

A rule is: conditions over the fact store (`when`) → an action (`cmd`+`parser`) →
what it `produces`, with a `tier`, a vault `note`, and a `scope` saying where it
attaches (a graph node, the engagement, or both).

Condition grammar (`when`, all must hold; `{any_of: [...]}` is an OR sub-list):
  var:NAME            variable NAME has a non-empty value
  port:N | port:any   a service on that port exists
  service:x | :any    a service named x exists
  artifact:kind       an artifact of that kind exists
  finding:text        a finding whose title/location contains text
  finding.class:c     a finding tagged class c  (sqli|xss|lfi|ssrf|idor|…)
  obs:kind[=value]    an observation of that kind (optionally value) exists
  obs.class:c         an observation with routing class c  (the params fan-out)
  tech:product        web-tech / service product present
  version:any         any service/tech version is known
  os:linux|windows    host OS known
  loot:kind | has:cred loot of that kind exists
  node:type           current node is of that type
  has:service|host    current node carries a service / host
  done:rule_id        a prior rule completed (this node or engagement)
  not:<predicate>     negation
"""
from dataclasses import dataclass, field

import yaml

from .config import PIPELINE_DIR, TIERS
from .db import cursor

_SVC_ALIASES = {
    "http": (":80", ":443", ":8080", ":8443", "http"),
    "smb": (":445", ":139", "smb", "microsoft-ds"),
    "ssh": (":22", "ssh"),
}


@dataclass
class Rule:
    id: str
    title: str = ""
    label: str = ""                       # node-display label (falls back to title)
    phase: str = "recon"
    tier: str = "active"
    scope: list = field(default_factory=lambda: ["engagement"])
    node: dict = field(default_factory=dict)   # {type, match, kind} for node scope
    when: list = field(default_factory=list)
    cmd: str = ""
    parser: str | None = None
    produces: list = field(default_factory=list)
    then: list = field(default_factory=list)   # advisory "→ Дальше" next-rule hints
    note: str | None = None
    rationale: str | None = None
    repeatable: bool = False
    kb: str | None = None                 # exploit-db | nuclei | default-creds | cve
    hint: bool = False                    # co-pilot lead only — no cmd, never executed

    def __post_init__(self):
        if self.tier not in TIERS:
            raise ValueError(f"rule {self.id}: bad tier {self.tier!r}")
        if not self.label:
            self.label = self.title or self.id
        if not self.title:
            self.title = self.label


_RULES_CACHE: dict = {}


def load_rules(directory=PIPELINE_DIR) -> list:
    """Parse pipeline/rules.yaml → [Rule]. Cached by (path, mtime) — the KB is static at
    runtime, and this is called on every suggest/applicable, so re-parsing is wasteful."""
    path = directory / "rules.yaml"
    key = (str(path), path.stat().st_mtime)
    if key not in _RULES_CACHE:
        with open(path, encoding="utf-8") as f:
            doc = yaml.safe_load(f) or {}
        _RULES_CACHE.clear()
        _RULES_CACHE[key] = [Rule(**r) for r in doc.get("rules", [])]
    return _RULES_CACHE[key]


# ── state gathering ──────────────────────────────────────────────────────────
def gather_state(engagement_id: int, asset_id: int | None) -> dict:
    from .variables import context_for
    ctx = context_for(engagement_id, asset_id)
    st = {
        "ctx": ctx,
        "vars": {k for k, v in ctx.items() if v},
        "ports": set(), "services": set(), "artifacts": set(),
        "findings": [], "finding_classes": set(),
        "obs": {}, "obs_classes": set(),
        "tech": set(), "versions": set(), "os": set(), "loot": set(),
    }
    with cursor() as c:
        for r in c.execute(
            "SELECT port, name, product, version FROM services "
            "WHERE engagement_id=? AND (asset_id=? OR ? IS NULL)",
            (engagement_id, asset_id, asset_id)):
            st["ports"].add(str(r["port"]))
            if r["name"]:
                st["services"].add(r["name"].lower())
            if r["product"]:
                st["tech"].add(r["product"].lower())
            if r["version"]:
                st["versions"].add((r["product"] or "").lower())
        for r in c.execute("SELECT kind FROM artifacts WHERE engagement_id=?", (engagement_id,)):
            if r["kind"]:
                st["artifacts"].add(r["kind"].lower())
        for r in c.execute("SELECT title, location, class FROM findings WHERE engagement_id=?",
                           (engagement_id,)):
            st["findings"].append(f"{r['title']} {r['location'] or ''}".lower())
            if r["class"]:
                st["finding_classes"].add(r["class"].lower())
        for r in c.execute("SELECT kind, name, value, class FROM observations WHERE engagement_id=?",
                           (engagement_id,)):
            st["obs"].setdefault(r["kind"].lower(), set()).add((r["value"] or r["name"] or "").lower())
            if r["class"]:
                st["obs_classes"].add(r["class"].lower())
            if r["kind"].lower() in ("tech", "cms"):
                if r["name"]:
                    st["tech"].add(r["name"].lower())
                if r["value"]:
                    st["versions"].add((r["name"] or "").lower())
            if r["kind"].lower() == "os" and (r["value"] or r["name"]):
                st["os"].add((r["value"] or r["name"]).lower())
        for r in c.execute("SELECT DISTINCT os FROM assets WHERE engagement_id=? AND os IS NOT NULL",
                           (engagement_id,)):
            if r["os"]:
                st["os"].add(r["os"].lower())
        for r in c.execute("SELECT DISTINCT kind FROM loot WHERE engagement_id=?", (engagement_id,)):
            st["loot"].add(r["kind"].lower())
    return st


# ── node attachment (svc aliases / substring), reused by node_actions ────────
def node_match(sel: str, node_type: str, node_id: str, node_data: dict) -> bool:
    """True if selector `sel` matches this node (svc = name/port aliases, else id substring)."""
    if not sel:
        return True
    sel = sel.lower()
    nid = (node_id or "").lower()
    if node_type == "svc":
        svc = (node_data.get("service") or "").lower()
        if sel in nid or sel in svc:
            return True
        return any(a in nid or a in svc for a in _SVC_ALIASES.get(sel, ()))
    return sel in nid


def rule_on_node(rule: Rule, node_type: str, node_id: str, node_data: dict) -> bool:
    """Does this rule attach to this node? (scope includes node + type + match/kind)."""
    if "node" not in rule.scope:
        return False
    want = rule.node.get("type")
    if want and want != node_type:
        return False
    if not node_match(rule.node.get("match", ""), node_type, node_id, node_data):
        return False
    return True


# ── condition evaluation (the one grammar) ───────────────────────────────────
def _one(pred, st, node, done):
    if isinstance(pred, dict):                      # {any_of: [...]}
        subs = pred.get("any_of", [])
        return any(_one(s, st, node, done) for s in subs)
    kind, _, val = str(pred).partition(":")
    v = val.lower()
    if kind == "not":
        return not _one(val, st, node, done)
    if kind == "var":
        return val.upper() in st["vars"]
    if kind == "port":
        return bool(st["ports"]) if v == "any" else v in st["ports"]
    if kind == "service":
        return bool(st["services"]) if v == "any" else v in st["services"]
    if kind == "artifact":
        return v in st["artifacts"]
    if kind == "finding":
        return any(v in f for f in st["findings"])
    if kind == "finding.class":
        return v in st["finding_classes"]
    if kind == "obs":
        if "=" in val:
            k, _, want = val.partition("=")
            return want.lower() in st["obs"].get(k.lower(), set())
        return v in st["obs"]
    if kind == "obs.class":
        return v in st["obs_classes"]
    if kind == "tech":
        return v in st["tech"]
    if kind == "version":
        return bool(st["versions"]) if v == "any" else v in st["versions"]
    if kind == "os":
        return bool(st["os"]) if v == "any" else v in st["os"]
    if kind == "loot":
        return bool(st["loot"]) if v == "any" else v in st["loot"]
    if kind == "node":
        return bool(node) and node.get("type") == v
    if kind == "has":
        if val in ("service", "host"):
            d = (node or {}).get("data") or {}
            x = d.get(val)
            return bool(x) and x != "-"
        # has:cred == "we hold reusable loot"; has:<kind> == that specific loot kind
        return bool(st["loot"]) if v == "cred" else v in st["loot"]
    if kind == "done":
        return val in (done or set())
    return False


def evaluate(when, st, node=None, done=None) -> bool:
    """All predicates in `when` must hold (each may be a string or {any_of:[...]})."""
    return all(_one(p, st, node, done) for p in (when or []))


def unmet(when, st, node=None, done=None) -> list:
    """Which top-level predicates fail — for co-pilot 'what would unlock this' hints."""
    return [p for p in (when or []) if not _one(p, st, node, done)]


# ── unified done-set (rule_runs ∪ legacy runs / node_runs) ───────────────────
def done_engagement(engagement_id: int, asset_id: int | None) -> set:
    """Rules completed at engagement scope. Union of rule_runs(node NULL) + legacy runs."""
    done = set()
    with cursor() as c:
        for r in c.execute(
            "SELECT DISTINCT rule_id FROM rule_runs "
            "WHERE engagement_id=? AND node_id IS NULL AND status='done'", (engagement_id,)):
            done.add(r["rule_id"])
        for r in c.execute(
            "SELECT DISTINCT step_id FROM runs "
            "WHERE engagement_id=? AND status='done' AND (asset_id=? OR ? IS NULL)",
            (engagement_id, asset_id, asset_id)):
            done.add(r["step_id"])
    return done


def done_node(engagement_id: int, node_id: str) -> set:
    """Rules completed on a node. Union of rule_runs(node) + legacy node_runs (last status)."""
    done = set()
    with cursor() as c:
        for r in c.execute(
            "SELECT DISTINCT rule_id FROM rule_runs "
            "WHERE engagement_id=? AND node_id=? AND status='done'", (engagement_id, node_id)):
            done.add(r["rule_id"])
        for r in c.execute(
            "SELECT action_id, status FROM node_runs WHERE engagement_id=? AND node_id=? AND id IN "
            "(SELECT MAX(id) FROM node_runs WHERE engagement_id=? AND node_id=? GROUP BY action_id)",
            (engagement_id, node_id, engagement_id, node_id)):
            if r["status"] == "done":
                done.add(r["action_id"])
    return done


def record_run(engagement_id, rule_id, node_id, status, reason=None, code=None, output_path=None):
    from .db import now
    with cursor() as c:
        c.execute(
            "INSERT INTO rule_runs(engagement_id, rule_id, node_id, status, reason, "
            "exit_code, output_path, ts) VALUES (?,?,?,?,?,?,?,?)",
            (engagement_id, rule_id, node_id, status, reason, code, output_path, now()))
