"""Per-node graph actions — now a thin adapter over the unified engine (app/engine.py).
Reads the merged pipeline/rules.yaml, takes rules whose scope includes 'node', groups
them by node type, and offers only what applies to a given node right now (matching +
`when` + unified done-set). This is what makes the graph chain forward instead of
re-offering finished commands.

Placeholders: {value} {host} {path} {service}. $VARS filled from engagement context.
Gating grammar + done-set live in engine; running/parsing/edge-growing stays here.
"""
import asyncio
import re
from dataclasses import dataclass, field
from pathlib import Path

from . import engine, parsers
from .config import TIER_EXPLOIT
from .db import cursor, log, now
from .executor import _OUTFILE, _computed_ctx
from .facts import apply_facts
from .scope import guard_for
from .variables import context_for, substitute

_PLACEHOLDER = re.compile(r"\{(value|host|path|service)\}")


@dataclass
class NodeAction:
    id: str
    label: str
    tier: str = "active"
    cmd: str = ""
    parser: str | None = None
    match: str = ""                       # node selector (svc alias / id substring)
    when: list = field(default_factory=list)
    produces: list = field(default_factory=list)
    repeatable: bool = False
    hint: bool = False                    # co-pilot lead — surfaced, never executed
    rationale: str | None = None
    note: str | None = None


def _action_from_rule(r) -> NodeAction:
    return NodeAction(id=r.id, label=r.label, tier=r.tier, cmd=r.cmd, parser=r.parser,
                      match=r.node.get("match", ""), when=r.when, produces=r.produces,
                      repeatable=r.repeatable, hint=r.hint, rationale=r.rationale, note=r.note)


def load_node_actions(directory=None):
    """{node_type: [NodeAction]} from all rules whose scope includes 'node'."""
    rules = engine.load_rules() if directory is None else engine.load_rules(directory)
    out: dict = {}
    for r in rules:
        if "node" not in r.scope:
            continue
        nt = r.node.get("type")
        if not nt:
            continue
        out.setdefault(nt, []).append(_action_from_rule(r))
    return out


NODE_ACTIONS = load_node_actions()


# ── state / asset resolution ─────────────────────────────────────────────────
def _active_asset_id(eid):
    with cursor() as c:
        r = c.execute("SELECT id FROM assets WHERE engagement_id=? AND active=1", (eid,)).fetchone()
        return r["id"] if r else None


def _resolve_asset_id(eid, node_type, node_id, node_data):
    node_data = node_data or {}
    with cursor() as c:
        if node_type in ("domain", "sub"):
            r = c.execute("SELECT id FROM assets WHERE engagement_id=? AND value=?", (eid, node_id)).fetchone()
        elif node_type == "svc":
            r = c.execute("SELECT id FROM assets WHERE engagement_id=? AND value=?",
                          (eid, node_data.get("host"))).fetchone()
        elif node_type == "file":
            r = c.execute("SELECT asset_id AS id FROM artifacts WHERE engagement_id=? AND path LIKE ?",
                          (eid, f"%{node_id}")).fetchone()
        elif node_type == "find":
            r = c.execute("SELECT asset_id AS id FROM findings WHERE engagement_id=? AND title=?",
                          (eid, node_id)).fetchone()
        else:
            r = None
    return r["id"] if r else None


# ── matching / applicability (delegated to engine) ──────────────────────────
def _matches(action, node_type, node_id, node_data):
    return engine.node_match(action.match, node_type, node_id, node_data or {})


def applicable(eid, node_type, node_id, node_data=None):
    """Runnable actions for this node now (matching + when + unified done)."""
    node_data = node_data or {}
    asset_id = _resolve_asset_id(eid, node_type, node_id, node_data) or _active_asset_id(eid)
    st = engine.gather_state(eid, asset_id)
    done = engine.done_node(eid, node_id)
    node = {"type": node_type, "id": node_id, "data": node_data}
    out = []
    for a in NODE_ACTIONS.get(node_type, []):
        if a.hint:
            continue
        if not _matches(a, node_type, node_id, node_data):
            continue
        if a.id in done and not a.repeatable:
            continue
        if not engine.evaluate(a.when, st, node=node, done=done):
            continue
        out.append(a)
    return out


def available_count(eid, node_type, node_id, node_data=None):
    return len(applicable(eid, node_type, node_id, node_data))


def relevant(node_type, node_id, node_data=None):
    """Every non-hint action matching this node (ignoring when/done) — the UI display set."""
    node_data = node_data or {}
    return [a for a in NODE_ACTIONS.get(node_type, [])
            if not a.hint and _matches(a, node_type, node_id, node_data)]


def node_leads(eid, node_type, node_id, node_data=None):
    """Co-pilot leads for this node (hint actions whose when holds) — never executed."""
    node_data = node_data or {}
    asset_id = _resolve_asset_id(eid, node_type, node_id, node_data) or _active_asset_id(eid)
    st = engine.gather_state(eid, asset_id)
    node = {"type": node_type, "id": node_id, "data": node_data}
    out = []
    for a in NODE_ACTIONS.get(node_type, []):
        if a.hint and _matches(a, node_type, node_id, node_data) and engine.evaluate(a.when, st, node=node):
            out.append({"id": a.id, "label": a.label, "note": a.note, "rationale": a.rationale})
    return out


# ── prepare / run ────────────────────────────────────────────────────────────
def prepare(eid, node_type, node_id, node_data, action):
    node_data = node_data or {}
    asset_id = _resolve_asset_id(eid, node_type, node_id, node_data) or _active_asset_id(eid)
    ctx = _computed_ctx(eid, asset_id)
    ph = {"value": node_id, "host": node_data.get("host") or node_id,
          "path": node_data.get("path") or node_id, "service": node_data.get("service") or ""}
    cmd = _PLACEHOLDER.sub(lambda m: ph[m.group(1)], action.cmd)
    cmd, missing, unsafe = substitute(cmd, ctx)
    blocked, ok = [], not missing and not unsafe
    if ok:
        ok, blocked = guard_for(eid).check_command(cmd)
    reason = ("out of scope: " + ", ".join(blocked) if blocked else
              "missing vars: " + ", ".join(missing) if missing else
              "unsafe var: " + ", ".join(unsafe) if unsafe else None)
    return {"asset_id": asset_id, "ctx": ctx, "cmd": cmd, "ok": ok, "reason": reason,
            "needs_approval": action.tier == TIER_EXPLOIT, "work": ctx.get("WORK", "")}


def _fact_node_id(f):
    t = f.get("type")
    if t == "asset":
        return f["value"]
    if t == "service":
        return f"{f.get('name') or 'svc'}:{f['port']}"
    if t == "finding":
        return f["title"]
    if t == "artifact":
        return f["path"].split("/")[-1]
    return None


def _record(eid, node_id, action_id, status, reason=None, code=None, output_path=None):
    # legacy per-node history (bridge reads node_runs for last status/output) …
    with cursor() as c:
        c.execute("INSERT INTO node_runs(engagement_id, node_id, action_id, status, reason, "
                  "exit_code, output_path, ts) VALUES (?,?,?,?,?,?,?,?)",
                  (eid, node_id, action_id, status, reason, code, output_path, now()))
    # … and the unified done-set the merged engine reads
    engine.record_run(eid, action_id, node_id, status, reason, code, output_path)


async def run(eid, node_type, node_id, node_data, action_id, on_line=None, approve=False):
    action = next((a for a in NODE_ACTIONS.get(node_type, []) if a.id == action_id), None)
    if not action:
        return {"status": "error", "reason": "unknown action"}
    if action.hint:
        return {"status": "error", "reason": "co-pilot lead — not runnable"}
    p = prepare(eid, node_type, node_id, node_data, action)

    if not p["ok"]:
        _record(eid, node_id, action_id, "blocked", p["reason"])
        log(eid, f"node '{node_id}' / {action_id} blocked: {p['reason']}", "warn")
        return {"status": "blocked", "reason": p["reason"]}
    if p["needs_approval"] and not approve:
        _record(eid, node_id, action_id, "awaiting_approval")
        return {"status": "awaiting_approval"}

    work = Path(p["work"]).expanduser()
    work.mkdir(parents=True, exist_ok=True)
    log_path = str(work / f"node-{node_id}-{action_id}.out".replace("/", "_").replace(":", "_"))
    log(eid, f"node '{node_id}' / {action_id} [{action.tier}] → {p['cmd']}", "ok")

    proc = await asyncio.create_subprocess_shell(
        p["cmd"], stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT, cwd=str(work))
    CAP, sent, last = 400, 0, ""
    with open(log_path, "w", encoding="utf-8", errors="ignore") as logf:
        async for raw in proc.stdout:
            line = raw.decode("utf-8", "ignore").rstrip("\n")
            logf.write(line + "\n")
            if line.strip():
                last = line.strip()
            if on_line and sent < CAP:
                await on_line(line)
                sent += 1
                if sent == CAP:
                    await on_line(f"… capped at {CAP} lines — full output in {log_path}")
    code = await proc.wait()

    facts = []
    if action.parser:
        fn = parsers.get(action.parser)
        if fn:
            out_file = None
            m = _OUTFILE.search(p["cmd"])
            if m:
                of = Path(m.group(1))
                of = of if of.is_absolute() else (work / of)
                if of.exists():
                    out_file = str(of)
            facts = fn(output_path=out_file or log_path, ctx=p["ctx"]) or []
    counts = apply_facts(eid, p["asset_id"], facts)

    with cursor() as c:
        for f in facts:
            child = _fact_node_id(f)
            if child and child != node_id:
                c.execute("INSERT OR IGNORE INTO edges(engagement_id, src, dst) VALUES (?,?,?)",
                          (eid, node_id, child))

    status = "done" if code == 0 else "error"
    reason = None if status == "done" else (last[:160] or f"exit {code}")
    _record(eid, node_id, action_id, status, reason, code, log_path)
    return {"status": status, "exit_code": code, "facts": counts, "reason": reason,
            "output_path": log_path}
