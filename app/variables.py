"""Variable context + command templating.
Vars are scoped: target (per-asset), global (whole engagement), loot (found, reusable).
$VAR / ${VAR} in a command template are filled from the active target's merged context."""
import re

from .config import ENGAGEMENTS_ROOT
from .db import cursor

_VAR = re.compile(r"\$\{?([A-Z_][A-Z0-9_]*)\}?")
# a substituted value that will be handed to a shell must look like a target token,
# not an injection. Allow url/host/port/path characters only.
_SAFE_VALUE = re.compile(r"^[A-Za-z0-9._:/?=&%@,+~\- ]*$")


def context_for(engagement_id: int, asset_id: int | None) -> dict:
    """Merge global + loot + this target's vars into one dict. Adds derived $WORK."""
    ctx: dict[str, str] = {}
    with cursor() as c:
        # global + loot first (asset_id IS NULL), then the target's own vars override
        rows = c.execute(
            "SELECT key, value, scope FROM variables "
            "WHERE engagement_id=? AND (asset_id IS NULL OR asset_id=?) "
            "ORDER BY (asset_id IS NULL) DESC",  # NULLs first, target last (wins)
            (engagement_id, asset_id),
        ).fetchall()
        for r in rows:
            if r["value"] is not None and r["value"] != "":
                ctx[r["key"]] = r["value"]
    ctx.setdefault("LPORT", "4444")
    if "WORK" not in ctx:
        anchor = ctx.get("DOMAIN") or ctx.get("IP") or f"eng{engagement_id}"
        ctx["WORK"] = str(ENGAGEMENTS_ROOT / anchor)
    return ctx


def substitute(template: str, ctx: dict):
    """Fill $VARs. Returns (resolved, missing, unsafe).
    missing = referenced vars with no value; unsafe = vars whose value fails validation."""
    missing, unsafe = [], []

    def repl(m):
        name = m.group(1)
        if name not in ctx:
            missing.append(name)
            return m.group(0)
        val = ctx[name]
        if not _SAFE_VALUE.match(val):
            unsafe.append(name)
        return val

    resolved = _VAR.sub(repl, template)
    return resolved, sorted(set(missing)), sorted(set(unsafe))


def set_var(engagement_id, asset_id, key, value, scope="target"):
    with cursor() as c:
        c.execute(
            "INSERT INTO variables(engagement_id, asset_id, scope, key, value) "
            "VALUES (?,?,?,?,?) "
            "ON CONFLICT(engagement_id, COALESCE(asset_id, -1), key) "
            "DO UPDATE SET value=excluded.value",
            (engagement_id, asset_id, scope, key, value),
        )
