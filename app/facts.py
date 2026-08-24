"""Apply parsed facts to the database (deduplicating) and emit timeline entries.
This is the only place raw-ish parser output becomes durable state."""
from .db import cursor, now, log


def _asset_id_for(c, engagement_id, value):
    row = c.execute(
        "SELECT id FROM assets WHERE engagement_id=? AND value=?", (engagement_id, value)
    ).fetchone()
    return row["id"] if row else None


def apply_facts(engagement_id: int, asset_id: int | None, facts: list) -> dict:
    counts = {"service": 0, "asset": 0, "artifact": 0, "finding": 0, "var": 0,
              "observation": 0, "loot": 0}
    with cursor() as c:
        for f in facts:
            t = f.get("type")
            if t == "service":
                cur = c.execute(
                    "INSERT OR IGNORE INTO services"
                    "(engagement_id, asset_id, port, proto, name, product, version, created) "
                    "VALUES (?,?,?,?,?,?,?,?)",
                    (engagement_id, asset_id, f["port"], f.get("proto", "tcp"),
                     f.get("name"), f.get("product"), f.get("version"), now()),
                )
                counts["service"] += cur.rowcount
            elif t == "asset":
                cur = c.execute(
                    "INSERT OR IGNORE INTO assets"
                    "(engagement_id, kind, value, source, status, created) VALUES (?,?,?,?,?,?)",
                    (engagement_id, f.get("kind", "host"), f["value"],
                     f.get("source"), f.get("status", "new"), now()),
                )
                counts["asset"] += cur.rowcount
            elif t == "artifact":
                cur = c.execute(
                    "INSERT OR IGNORE INTO artifacts"
                    "(engagement_id, asset_id, path, kind, lines, created) VALUES (?,?,?,?,?,?)",
                    (engagement_id, asset_id, f["path"], f.get("kind"), f.get("lines"), now()),
                )
                counts["artifact"] += cur.rowcount
            elif t == "finding":
                cur = c.execute(
                    "INSERT OR IGNORE INTO findings"
                    "(engagement_id, asset_id, title, severity, status, tool, location, class, created) "
                    "VALUES (?,?,?,?,?,?,?,?,?)",
                    (engagement_id, asset_id, f["title"], f.get("severity", "Info"),
                     f.get("status", "open"), f.get("tool"), f.get("location"),
                     f.get("class"), now()),
                )
                counts["finding"] += cur.rowcount
            elif t == "scope":
                # a resolved IP of an in-scope host is authorised automatically (transparently)
                cur = c.execute("INSERT OR IGNORE INTO scope(engagement_id, kind, value) VALUES (?,?,?)",
                                (engagement_id, f.get("kind", "ip"), f["value"]))
                if cur.rowcount:
                    c.execute("INSERT INTO timeline(engagement_id, ts, kind, message) VALUES (?,?,?,?)",
                              (engagement_id, now(), "ok",
                               f"scope: authorized {f['value']} (resolved from in-scope host)"))
            elif t == "observation":
                cur = c.execute(
                    "INSERT OR IGNORE INTO observations"
                    "(engagement_id, asset_id, kind, name, value, class, meta, source, created) "
                    "VALUES (?,?,?,?,?,?,?,?,?)",
                    (engagement_id, asset_id, f["kind"], f.get("name"), f.get("value"),
                     f.get("class"), f.get("meta"), f.get("source"), now()),
                )
                counts["observation"] += cur.rowcount
                # an observed OS attaches to the asset row too (drives privesc branch)
                if f["kind"] == "os" and f.get("value") and asset_id:
                    c.execute("UPDATE assets SET os=? WHERE id=? AND (os IS NULL OR os='')",
                              (f["value"], asset_id))
            elif t == "loot":
                cur = c.execute(
                    "INSERT OR IGNORE INTO loot"
                    "(engagement_id, asset_id, kind, username, secret, service, location, "
                    "cracked, source, created) VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (engagement_id, asset_id, f["kind"], f.get("username"), f.get("secret"),
                     f.get("service"), f.get("location"), 1 if f.get("cracked") else 0,
                     f.get("source"), now()),
                )
                counts["loot"] += cur.rowcount
            elif t == "var":
                # target-scoped vars land on the active asset; global/loot on NULL
                scope = f.get("scope", "target")
                target = asset_id if scope == "target" else None
                c.execute(
                    "INSERT INTO variables(engagement_id, asset_id, scope, key, value) "
                    "VALUES (?,?,?,?,?) "
                    "ON CONFLICT(engagement_id, COALESCE(asset_id, -1), key) "
                    "DO UPDATE SET value=excluded.value",
                    (engagement_id, target, scope, f["key"], f["value"]),
                )
                counts["var"] += 1

    summary = ", ".join(f"{v} {k}" for k, v in counts.items() if v)
    if summary:
        log(engagement_id, f"facts applied: {summary}", "ok")
    return counts
