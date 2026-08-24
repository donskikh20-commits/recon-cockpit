"""pywebview JS↔Python bridge — exposes the core to the webview as
window.pywebview.api.*. No HTTP server: the UI calls Python directly, and the
executor pushes console lines back with window.evaluate_js.

Every method returns JSON-native values (dict/list/str/int/bool/None)."""
import asyncio
import ipaddress
import json
from pathlib import Path

from . import executor, node_actions
from .config import ENGAGEMENTS_ROOT
from .db import connect, cursor, now
from .pipeline import load_pipeline, suggest
from .variables import set_var

PIPELINE = load_pipeline()


def _rows(sql, args=()):
    with cursor() as c:
        return [dict(r) for r in c.execute(sql, args).fetchall()]


def _one(sql, args=()):
    r = _rows(sql, args)
    return r[0] if r else None


def _active_asset_id(eid):
    r = _one("SELECT id FROM assets WHERE engagement_id=? AND active=1", (eid,))
    return r["id"] if r else None


def _classify(value):
    try:
        ipaddress.ip_address(value)
        return "host"
    except ValueError:
        return "domain"


class Api:
    window = None  # set by desktop.py; used to push console lines into the page

    # ── reads ────────────────────────────────────────────────────────────
    def engagements(self):
        return _rows("SELECT id, name, created FROM engagements ORDER BY id")

    def engagement(self, eid):
        e = _one("SELECT id, name, created, work_root FROM engagements WHERE id=?", (eid,))
        if not e:
            return None
        e["scope"] = _rows("SELECT kind, value FROM scope WHERE engagement_id=?", (eid,))
        e["active_asset_id"] = _active_asset_id(eid)
        return e

    def assets(self, eid):
        return _rows("SELECT id, kind, value, source, status, active FROM assets "
                     "WHERE engagement_id=? ORDER BY active DESC, id", (eid,))

    def vars(self, eid, asset_id=None):
        return _rows("SELECT scope, key, value FROM variables "
                     "WHERE engagement_id=? AND (asset_id IS NULL OR asset_id=?) "
                     "ORDER BY CASE scope WHEN 'target' THEN 0 WHEN 'global' THEN 1 ELSE 2 END, key",
                     (eid, asset_id))

    def services(self, eid, asset_id=None):
        return _rows("SELECT port, proto, name, product, version FROM services "
                     "WHERE engagement_id=? AND asset_id=? ORDER BY port", (eid, asset_id))

    def findings(self, eid):
        return _rows("SELECT title, severity, status, tool, location FROM findings "
                     "WHERE engagement_id=? ORDER BY CASE severity WHEN 'Critical' THEN 0 "
                     "WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 ELSE 4 END", (eid,))

    def timeline(self, eid):
        return _rows("SELECT ts, kind, message FROM timeline WHERE engagement_id=? "
                     "ORDER BY id DESC LIMIT 100", (eid,))

    def graph(self, eid):
        nodes, links = [], []

        def add(nid, t, data):
            nodes.append({"id": nid, "t": t, "data": data})

        for a in _rows("SELECT id, kind, value, status, source FROM assets WHERE engagement_id=?", (eid,)):
            t = "domain" if a["kind"] in ("domain", "host", "ip") else "sub"
            add(a["value"], t, {"kind": a["kind"], "status": a["status"], "source": a["source"] or "-"})
        for s in _rows("SELECT a.value AS host, s.port, s.name, s.product, s.version FROM services s "
                       "JOIN assets a ON a.id=s.asset_id WHERE s.engagement_id=?", (eid,)):
            nid = f"{s['name'] or 'svc'}:{s['port']}"
            add(nid, "svc", {"service": f"{s['product'] or ''} {s['version'] or ''}".strip() or "-", "host": s["host"]})
            links.append([s["host"], nid])
        for f in _rows("SELECT f.title, f.severity, f.location, f.tool, a.value AS host FROM findings f "
                       "LEFT JOIN assets a ON a.id=f.asset_id WHERE f.engagement_id=?", (eid,)):
            add(f["title"], "find", {"severity": f["severity"], "loc": f["location"] or "-", "tool": f["tool"] or "-"})
            if f["host"]:
                links.append([f["host"], f["title"]])
        for ar in _rows("SELECT a.value AS host, ar.path, ar.kind, ar.lines FROM artifacts ar "
                        "LEFT JOIN assets a ON a.id=ar.asset_id WHERE ar.engagement_id=?", (eid,)):
            base = ar["path"].split("/")[-1]
            add(base, "file", {"path": ar["path"], "kind": ar["kind"] or "-", "lines": ar["lines"]})
            if ar["host"]:
                links.append([ar["host"], base])
        # explicit edges grown by node-actions
        for e in _rows("SELECT src, dst FROM edges WHERE engagement_id=?", (eid,)):
            links.append([e["src"], e["dst"]])
        # per-node badge: is there anything left to run here?
        for n in nodes:
            n["av"] = node_actions.available_count(eid, n["t"], n["id"], n.get("data"))
        return {"nodes": nodes, "links": links}

    def node_actions(self, eid, node_id, node_type, node_data=None):
        """Actions to show for a node: runnable next steps + any that already ran
        (with status + output). Locked future steps with no history are hidden."""
        last = {r["action_id"]: r for r in _rows(
            "SELECT action_id, status, output_path FROM node_runs WHERE engagement_id=? AND node_id=? AND id IN "
            "(SELECT MAX(id) FROM node_runs WHERE engagement_id=? AND node_id=? GROUP BY action_id)",
            (eid, node_id, eid, node_id))}
        runnable = {a.id for a in node_actions.applicable(eid, node_type, node_id, node_data)}
        out = []
        for a in node_actions.relevant(node_type, node_id, node_data):
            lr = last.get(a.id)
            if a.id not in runnable and not lr:
                continue  # future step, preconditions not met yet — hide until relevant
            p = node_actions.prepare(eid, node_type, node_id, node_data, a)
            out.append({"id": a.id, "label": a.label, "tier": a.tier, "rationale": a.rationale,
                        "cmd": p["cmd"], "ok": p["ok"], "reason": p["reason"],
                        "needs_approval": p["needs_approval"], "runnable": a.id in runnable,
                        "last_status": lr["status"] if lr else None,
                        "output_path": lr["output_path"] if lr else None})
        return out

    def read_output(self, path, max_bytes=20000):
        p = Path(path).expanduser().resolve()
        root = Path(ENGAGEMENTS_ROOT).expanduser().resolve()
        try:
            p.relative_to(root)
        except ValueError:
            return {"error": "path outside work dir"}
        if not p.exists():
            return {"error": "output file not found"}
        size = p.stat().st_size
        text = p.read_bytes()[:max_bytes].decode("utf-8", "ignore")
        return {"path": str(p), "text": text, "truncated": size > max_bytes, "size": size}

    def run_node_action(self, eid, node_id, node_type, node_data, action_id, approve=False):
        win = Api.window

        async def on_line(line):
            if win is not None:
                win.evaluate_js("window.__console(%s)" % json.dumps(line))

        return asyncio.run(node_actions.run(eid, node_type, node_id, node_data, action_id,
                                            on_line=on_line, approve=approve))

    def suggestions(self, eid, asset_id=None):
        aid = asset_id if asset_id else _active_asset_id(eid)
        out = []
        for s in suggest(eid, aid, PIPELINE):
            p = executor.prepare(s, eid, aid)
            out.append({"id": s.id, "title": s.title, "phase": s.phase, "tier": s.tier,
                        "rationale": s.rationale, "note": s.note, "cmd": p.cmd, "then": s.then,
                        "ok": p.ok, "reason": p.reason, "needs_approval": p.needs_approval})
        return out

    def leads(self, eid, asset_id=None):
        """Co-pilot 'where to dig next' — hint rules whose conditions hold. No command."""
        from .pipeline import leads as _leads
        return _leads(eid, asset_id if asset_id else _active_asset_id(eid))

    def node_leads(self, eid, node_id, node_type, node_data=None):
        return node_actions.node_leads(eid, node_type, node_id, node_data)

    # ── writes ───────────────────────────────────────────────────────────
    def set_active(self, eid, asset_id):
        with cursor() as c:
            c.execute("UPDATE assets SET active=0 WHERE engagement_id=?", (eid,))
            c.execute("UPDATE assets SET active=1 WHERE id=? AND engagement_id=?", (asset_id, eid))
        return {"ok": True}

    def set_var(self, eid, payload):
        scope = payload.get("scope", "target")
        key = payload["key"].strip().upper()
        asset_id = payload.get("asset_id") if scope == "target" else None
        set_var(eid, asset_id, key, payload.get("value", ""), scope)
        return {"ok": True}

    def add_asset(self, eid, value):
        value = (value or "").strip()
        if not value:
            return {"error": "value required"}
        kind = "domain" if _classify(value) == "domain" else "host"
        with cursor() as c:
            c.execute("INSERT OR IGNORE INTO assets(engagement_id, kind, value, source, status, created) "
                      "VALUES (?,?,?,?,?,?)", (eid, kind, value, "manual", "new", now()))
        return {"ok": True}

    def update_finding(self, eid, payload):
        with cursor() as c:
            c.execute("UPDATE findings SET status=? WHERE engagement_id=? AND title=? "
                      "AND IFNULL(location,'')=IFNULL(?,'')",
                      (payload.get("status", "open"), eid, payload["title"], payload.get("location", "")))
        return {"ok": True}

    def create_engagement(self, payload):
        name = (payload.get("name") or "").strip()
        if not name:
            return {"error": "name required"}
        targets = [t.strip() for t in payload.get("targets", []) if t.strip()]
        scope = payload.get("scope") or []
        if not scope:
            for t in targets:
                scope.append({"kind": "cidr" if "/" in t else _classify(t).replace("host", "ip"),
                              "value": t if _classify(t) == "host" or "/" in t else f"*.{t}"})
        with connect() as conn:
            c = conn.cursor()
            try:
                c.execute("INSERT INTO engagements(name, created, work_root) VALUES (?,?,?)",
                          (name, now(), str(ENGAGEMENTS_ROOT / name)))
            except Exception:
                return {"error": "name already exists"}
            eid = c.lastrowid
            for s in scope:
                c.execute("INSERT OR IGNORE INTO scope(engagement_id, kind, value) VALUES (?,?,?)",
                          (eid, s["kind"], s["value"]))
            c.execute("INSERT INTO variables(engagement_id, asset_id, scope, key, value) VALUES (?,?,?,?,?)",
                      (eid, None, "global", "WORK", str(ENGAGEMENTS_ROOT / name)))
            first = None
            for i, t in enumerate(targets):
                kind = "domain" if _classify(t) == "domain" else "host"
                c.execute("INSERT OR IGNORE INTO assets(engagement_id, kind, value, source, status, active, created) "
                          "VALUES (?,?,?,?,?,?,?)", (eid, kind, t, "scope", "new", 1 if i == 0 else 0, now()))
                aid = c.execute("SELECT id FROM assets WHERE engagement_id=? AND value=?", (eid, t)).fetchone()["id"]
                if i == 0:
                    first = aid
                if kind == "domain":
                    c.execute("INSERT INTO variables(engagement_id, asset_id, scope, key, value) VALUES (?,?,?,?,?)",
                              (eid, aid, "target", "DOMAIN", t))
                    c.execute("INSERT INTO variables(engagement_id, asset_id, scope, key, value) VALUES (?,?,?,?,?)",
                              (eid, aid, "target", "URL", f"http://{t}"))
                else:
                    c.execute("INSERT INTO variables(engagement_id, asset_id, scope, key, value) VALUES (?,?,?,?,?)",
                              (eid, aid, "target", "IP", t))
                    c.execute("INSERT INTO variables(engagement_id, asset_id, scope, key, value) VALUES (?,?,?,?,?)",
                              (eid, aid, "target", "URL", f"http://{t}"))
            conn.commit()
        return {"id": eid, "active_asset_id": first}

    # ── run a step (streams console lines into the page) ─────────────────
    def run_step(self, eid, step_id, asset_id=None, approve=False):
        step = PIPELINE.get(step_id)
        if not step:
            return {"error": "unknown step"}
        aid = asset_id if asset_id else _active_asset_id(eid)
        win = Api.window

        async def on_line(line):
            if win is not None:
                win.evaluate_js("window.__console(%s)" % json.dumps(line))

        result = asyncio.run(executor.run(step, eid, aid, on_line=on_line, approve=approve))
        result.pop("prepared", None)
        return result
