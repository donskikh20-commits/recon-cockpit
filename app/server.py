"""Starlette web layer: REST for state, WebSocket for the live console, static frontend.
Deliberately thin — all logic lives in the pure-stdlib core modules."""
import asyncio
import json

from starlette.applications import Starlette
from starlette.responses import JSONResponse, FileResponse
from starlette.routing import Route, WebSocketRoute, Mount
from starlette.staticfiles import StaticFiles

from .config import FRONTEND_DIR
from .db import connect, cursor, init_db
from . import executor
from .pipeline import load_pipeline, suggest
from .scope import guard_for

PIPELINE = load_pipeline()

# engagement_id -> set of connected websockets (live console/refresh)
SUBS: dict[int, set] = {}


async def broadcast(eng_id: int, event: dict):
    dead = []
    for ws in SUBS.get(eng_id, set()):
        try:
            await ws.send_text(json.dumps(event))
        except Exception:
            dead.append(ws)
    for ws in dead:
        SUBS.get(eng_id, set()).discard(ws)


def rows(sql, args=()):
    with cursor() as c:
        return [dict(r) for r in c.execute(sql, args).fetchall()]


def one(sql, args=()):
    r = rows(sql, args)
    return r[0] if r else None


def active_asset_id(eng_id):
    r = one("SELECT id FROM assets WHERE engagement_id=? AND active=1", (eng_id,))
    return r["id"] if r else None


# ── REST ────────────────────────────────────────────────────────────────────
async def engagements(req):
    if req.method == "POST":
        return await create_engagement(req)
    return JSONResponse(rows("SELECT id, name, created FROM engagements ORDER BY id"))


def _classify(value: str) -> str:
    import ipaddress
    try:
        ipaddress.ip_address(value)
        return "host"
    except ValueError:
        return "domain"


async def create_engagement(req):
    """Create an engagement with scope + targets. Derives scope from targets if omitted,
    and seeds $DOMAIN/$IP/$URL/$WORK so the co-pilot has something to suggest immediately."""
    from .db import now
    from .config import ENGAGEMENTS_ROOT
    b = await req.json()
    name = (b.get("name") or "").strip()
    if not name:
        return JSONResponse({"error": "name required"}, status_code=400)
    targets = [t.strip() for t in b.get("targets", []) if t.strip()]
    scope = b.get("scope") or []
    if not scope:  # derive from targets
        for t in targets:
            scope.append({"kind": "cidr" if "/" in t else _classify(t).replace("host", "ip"),
                          "value": t if _classify(t) == "host" or "/" in t else f"*.{t}"})
    with connect() as conn:
        c = conn.cursor()
        try:
            c.execute("INSERT INTO engagements(name, created, work_root) VALUES (?,?,?)",
                      (name, now(), str(ENGAGEMENTS_ROOT / name)))
        except Exception:
            return JSONResponse({"error": "name already exists"}, status_code=409)
        eid = c.lastrowid
        for s in scope:
            c.execute("INSERT OR IGNORE INTO scope(engagement_id, kind, value) VALUES (?,?,?)",
                      (eid, s["kind"], s["value"]))
        c.execute("INSERT INTO variables(engagement_id, asset_id, scope, key, value) VALUES (?,?,?,?,?)",
                  (eid, None, "global", "WORK", str(ENGAGEMENTS_ROOT / name)))
        first_id = None
        for i, t in enumerate(targets):
            kind = "domain" if _classify(t) == "domain" else "host"
            c.execute("INSERT OR IGNORE INTO assets(engagement_id, kind, value, source, status, active, created) "
                      "VALUES (?,?,?,?,?,?,?)", (eid, kind, t, "scope", "new", 1 if i == 0 else 0, now()))
            aid = c.execute("SELECT id FROM assets WHERE engagement_id=? AND value=?", (eid, t)).fetchone()["id"]
            if i == 0:
                first_id = aid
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
    return JSONResponse({"id": eid, "active_asset_id": first_id})


async def add_asset(req):
    from .db import now
    eid = int(req.path_params["id"])
    b = await req.json()
    value = (b.get("value") or "").strip()
    if not value:
        return JSONResponse({"error": "value required"}, status_code=400)
    kind = b.get("kind") or ("domain" if _classify(value) == "domain" else "host")
    with cursor() as c:
        c.execute("INSERT OR IGNORE INTO assets(engagement_id, kind, value, source, status, created) "
                  "VALUES (?,?,?,?,?,?)", (eid, kind, value, b.get("source", "manual"), "new", now()))
    await broadcast(eid, {"type": "refresh", "scope": "assets"})
    return JSONResponse({"ok": True})


async def engagement(req):
    eid = int(req.path_params["id"])
    eng = one("SELECT id, name, created, work_root FROM engagements WHERE id=?", (eid,))
    if not eng:
        return JSONResponse({"error": "not found"}, status_code=404)
    eng["scope"] = rows("SELECT kind, value FROM scope WHERE engagement_id=?", (eid,))
    eng["active_asset_id"] = active_asset_id(eid)
    return JSONResponse(eng)


async def assets(req):
    if req.method == "POST":
        return await add_asset(req)
    eid = int(req.path_params["id"])
    return JSONResponse(rows(
        "SELECT id, kind, value, source, status, active FROM assets WHERE engagement_id=? ORDER BY active DESC, id",
        (eid,)))


async def set_active(req):
    eid = int(req.path_params["id"])
    body = await req.json()
    aid = int(body["asset_id"])
    with cursor() as c:
        c.execute("UPDATE assets SET active=0 WHERE engagement_id=?", (eid,))
        c.execute("UPDATE assets SET active=1 WHERE id=? AND engagement_id=?", (aid, eid))
    await broadcast(eid, {"type": "refresh", "scope": "target"})
    return JSONResponse({"ok": True, "active_asset_id": aid})


async def variables(req):
    eid = int(req.path_params["id"])
    aid = req.query_params.get("asset_id") or active_asset_id(eid)
    return JSONResponse(rows(
        "SELECT scope, key, value FROM variables WHERE engagement_id=? AND (asset_id IS NULL OR asset_id=?) "
        "ORDER BY CASE scope WHEN 'target' THEN 0 WHEN 'global' THEN 1 ELSE 2 END, key",
        (eid, aid)))


async def set_variable(req):
    eid = int(req.path_params["id"])
    body = await req.json()
    scope = body.get("scope", "target")
    key = body["key"].strip().upper()
    value = body.get("value", "")
    asset_id = int(body["asset_id"]) if (scope == "target" and body.get("asset_id")) else None
    from .variables import set_var
    set_var(eid, asset_id, key, value, scope)
    await broadcast(eid, {"type": "refresh", "scope": "vars"})
    return JSONResponse({"ok": True})


async def services(req):
    eid = int(req.path_params["id"])
    aid = req.query_params.get("asset_id") or active_asset_id(eid)
    return JSONResponse(rows(
        "SELECT port, proto, name, product, version FROM services WHERE engagement_id=? AND asset_id=? ORDER BY port",
        (eid, aid)))


async def findings(req):
    eid = int(req.path_params["id"])
    return JSONResponse(rows(
        "SELECT title, severity, status, tool, location FROM findings WHERE engagement_id=? "
        "ORDER BY CASE severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 "
        "WHEN 'Low' THEN 3 ELSE 4 END", (eid,)))


async def update_finding(req):
    eid = int(req.path_params["id"])
    b = await req.json()
    with cursor() as c:
        c.execute("UPDATE findings SET status=? WHERE engagement_id=? AND title=? AND IFNULL(location,'')=IFNULL(?,'')",
                  (b.get("status", "open"), eid, b["title"], b.get("location", "")))
    return JSONResponse({"ok": True})


async def timeline(req):
    eid = int(req.path_params["id"])
    return JSONResponse(rows(
        "SELECT ts, kind, message FROM timeline WHERE engagement_id=? ORDER BY id DESC LIMIT 100", (eid,)))


async def graph(req):
    """Derive an Obsidian-style node/link graph from the current state."""
    eid = int(req.path_params["id"])
    nodes, links = [], []

    def add(nid, t, data):
        nodes.append({"id": nid, "t": t, "data": data})

    for a in rows("SELECT id, kind, value, status, source FROM assets WHERE engagement_id=?", (eid,)):
        t = "domain" if a["kind"] in ("domain", "host", "ip") else "sub"
        add(a["value"], t, {"kind": a["kind"], "status": a["status"], "source": a["source"] or "-"})
    for s in rows("SELECT a.value AS host, s.port, s.name, s.product, s.version FROM services s "
                  "JOIN assets a ON a.id=s.asset_id WHERE s.engagement_id=?", (eid,)):
        nid = f"{s['name'] or 'svc'}:{s['port']}"
        add(nid, "svc", {"service": f"{s['product'] or ''} {s['version'] or ''}".strip() or "-", "host": s["host"]})
        links.append([s["host"], nid])
    for f in rows("SELECT title, severity, location, tool FROM findings WHERE engagement_id=?", (eid,)):
        add(f["title"], "find", {"severity": f["severity"], "loc": f["location"] or "-", "tool": f["tool"] or "-"})
    for ar in rows("SELECT a.value AS host, ar.path, ar.kind, ar.lines FROM artifacts ar "
                   "LEFT JOIN assets a ON a.id=ar.asset_id WHERE ar.engagement_id=?", (eid,)):
        base = ar["path"].split("/")[-1]
        add(base, "file", {"path": ar["path"], "kind": ar["kind"] or "-", "lines": ar["lines"]})
        if ar["host"]:
            links.append([ar["host"], base])
    return JSONResponse({"nodes": nodes, "links": links})


async def suggestions(req):
    """Co-pilot payload: applicable steps, each resolved + scope-checked."""
    eid = int(req.path_params["id"])
    aid = req.query_params.get("asset_id")
    aid = int(aid) if aid else active_asset_id(eid)
    out = []
    for s in suggest(eid, aid, PIPELINE):
        p = executor.prepare(s, eid, aid)
        out.append({
            "id": s.id, "title": s.title, "phase": s.phase, "tier": s.tier,
            "rationale": s.rationale, "note": s.note, "cmd": p.cmd,
            "ok": p.ok, "reason": p.reason, "needs_approval": p.needs_approval,
        })
    return JSONResponse(out)


async def run_step(req):
    eid = int(req.path_params["id"])
    body = await req.json()
    step = PIPELINE.get(body.get("step_id"))
    if not step:
        return JSONResponse({"error": "unknown step"}, status_code=400)
    aid = int(body["asset_id"]) if body.get("asset_id") else active_asset_id(eid)
    approve = bool(body.get("approve"))

    async def on_line(line):
        await broadcast(eid, {"type": "line", "step": step.id, "line": line})

    await broadcast(eid, {"type": "run_start", "step": step.id, "tier": step.tier})
    result = await executor.run(step, eid, aid, on_line=on_line, approve=approve)
    await broadcast(eid, {"type": "run_end", "step": step.id, "status": result["status"]})
    result.pop("prepared", None)
    return JSONResponse(result)


async def index(req):
    idx = FRONTEND_DIR / "index.html"
    if idx.exists():
        return FileResponse(idx)
    return JSONResponse({"ok": "ReconCockpit API. Frontend not built yet."})


# ── WebSocket ────────────────────────────────────────────────────────────────
async def ws_endpoint(ws):
    eid = int(ws.path_params["id"])
    await ws.accept()
    SUBS.setdefault(eid, set()).add(ws)
    try:
        while True:
            await ws.receive_text()  # keepalive; client isn't required to send
    except Exception:
        pass
    finally:
        SUBS.get(eid, set()).discard(ws)


routes = [
    Route("/", index),
    Route("/api/engagements", engagements, methods=["GET", "POST"]),
    Route("/api/engagement/{id:int}", engagement),
    Route("/api/engagement/{id:int}/assets", assets, methods=["GET", "POST"]),
    Route("/api/engagement/{id:int}/active", set_active, methods=["POST"]),
    Route("/api/engagement/{id:int}/vars", variables),
    Route("/api/engagement/{id:int}/vars/set", set_variable, methods=["POST"]),
    Route("/api/engagement/{id:int}/services", services),
    Route("/api/engagement/{id:int}/findings", findings),
    Route("/api/engagement/{id:int}/finding", update_finding, methods=["POST"]),
    Route("/api/engagement/{id:int}/timeline", timeline),
    Route("/api/engagement/{id:int}/graph", graph),
    Route("/api/engagement/{id:int}/suggestions", suggestions),
    Route("/api/engagement/{id:int}/run", run_step, methods=["POST"]),
    WebSocketRoute("/ws/{id:int}", ws_endpoint),
]
if (FRONTEND_DIR / "assets").exists():
    routes.append(Mount("/assets", app=StaticFiles(directory=FRONTEND_DIR / "assets"), name="assets"))

init_db()
app = Starlette(routes=routes)
