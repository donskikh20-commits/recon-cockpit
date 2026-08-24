"""Executor: turn a Step + active target into a real command, guard it, run it,
and feed the output back through a parser into facts.

Gating (co-pilot model):
  passive → runnable      active → needs a Run      exploit → needs Approve
Scope guard refuses any command that would touch a host outside the allowlist."""
import asyncio
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from . import parsers
from .config import TIER_EXPLOIT
from .db import cursor, now, log
from .facts import apply_facts
from .scope import guard_for
from .variables import context_for

# wordlist defaults from the vault's setenv.sh, only used if not set as vars
_DEFAULTS = {
    "DIRLIST": os.environ.get("DIRLIST", str(Path.home() / "tools/SecLists/Discovery/Web-Content/raft-medium-directories.txt")),
    "WORDLIST": os.environ.get("WORDLIST", str(Path.home() / "tools/SecLists/Passwords/Leaked-Databases/rockyou.txt")),
    "SUBLIST": os.environ.get("SUBLIST", str(Path.home() / "tools/SecLists/Discovery/DNS/subdomains-top1million-5000.txt")),
    "LFILIST": os.environ.get("LFILIST", str(Path.home() / "tools/SecLists/Fuzzing/LFI/LFI-Jhaddix.txt")),
}
_OUTFILE = re.compile(r"(?:-oX|-oN|-oG|-o|tee)\s+(\S+)")


@dataclass
class Prepared:
    step_id: str
    tier: str
    cmd: str = ""
    work: str = ""
    out_file: str | None = None
    parser: str | None = None
    missing: list = field(default_factory=list)
    unsafe: list = field(default_factory=list)
    blocked: list = field(default_factory=list)   # out-of-scope hosts
    ok: bool = False
    needs_approval: bool = False
    ctx: dict = field(default_factory=dict)

    @property
    def reason(self):
        if self.blocked:
            return f"out of scope: {', '.join(self.blocked)}"
        if self.missing:
            return f"missing vars: {', '.join(self.missing)}"
        if self.unsafe:
            return f"unsafe var value: {', '.join(self.unsafe)}"
        return None


def _computed_ctx(engagement_id, asset_id):
    ctx = context_for(engagement_id, asset_id)
    for k, v in _DEFAULTS.items():
        ctx.setdefault(k, v)
    with cursor() as c:
        ports = [str(r["port"]) for r in c.execute(
            "SELECT DISTINCT port FROM services WHERE engagement_id=? AND (asset_id=? OR ? IS NULL) ORDER BY port",
            (engagement_id, asset_id, asset_id))]
        products = [f'{r["product"]} {r["version"]}'.strip() for r in c.execute(
            "SELECT DISTINCT product, version FROM services "
            "WHERE engagement_id=? AND (asset_id=? OR ? IS NULL) AND product IS NOT NULL",
            (engagement_id, asset_id, asset_id)) if r["product"]]
    if ports:
        ctx["PORTS"] = ",".join(ports)
    if products:
        # for searchsploit: quote each "product version" term
        ctx["PRODUCTS"] = " ".join(f'"{p}"' for p in products)
    return ctx


def prepare(step, engagement_id, asset_id) -> Prepared:
    from .variables import substitute
    ctx = _computed_ctx(engagement_id, asset_id)
    resolved, missing, unsafe = substitute(step.cmd, ctx)
    p = Prepared(step_id=step.id, tier=step.tier, cmd=resolved, parser=step.parser,
                 work=ctx.get("WORK", ""), missing=missing, unsafe=unsafe, ctx=ctx)
    m = _OUTFILE.search(resolved)
    if m:
        p.out_file = m.group(1)
    if not missing and not unsafe:
        allowed, offending = guard_for(engagement_id).check_command(resolved)
        p.blocked = offending
        p.ok = allowed
    p.needs_approval = (step.tier == TIER_EXPLOIT)
    return p


async def run(step, engagement_id, asset_id, on_line=None, approve=False) -> dict:
    """Execute a prepared step. on_line(str) is called per output line (for the WS console)."""
    p = prepare(step, engagement_id, asset_id)

    def record(status, code=None):
        with cursor() as c:
            c.execute(
                "INSERT INTO runs(engagement_id, asset_id, step_id, cmd, risk, status, "
                "exit_code, output_path, started, finished) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (engagement_id, asset_id, step.id, p.cmd, step.tier, status, code,
                 log_path if status in ("done", "error") else None, started, now()),
            )

    started = now()
    if not p.ok:
        log(engagement_id, f"blocked '{step.id}': {p.reason}", "warn")
        record("blocked")
        return {"status": "blocked", "reason": p.reason, "prepared": p}
    if p.needs_approval and not approve:
        record("awaiting_approval")
        return {"status": "awaiting_approval", "prepared": p}

    work = Path(p.work).expanduser()
    work.mkdir(parents=True, exist_ok=True)
    log_path = str(work / f"{step.id}.out")
    log(engagement_id, f"run '{step.id}' [{step.tier}] → {p.cmd}", "ok")

    proc = await asyncio.create_subprocess_shell(
        p.cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT, cwd=str(work),
    )
    # Stream to the console with backpressure (awaited, in order) so run_end never races
    # ahead of pending lines. Cap console volume — heavy tools (gau, ffuf) would flood the
    # UI; the full output always lands in log_path anyway.
    CONSOLE_CAP = 400
    sent = 0
    with open(log_path, "w", encoding="utf-8", errors="ignore") as logf:
        async for raw in proc.stdout:
            line = raw.decode("utf-8", "ignore").rstrip("\n")
            logf.write(line + "\n")
            if on_line and sent < CONSOLE_CAP:
                await on_line(line)
                sent += 1
                if sent == CONSOLE_CAP:
                    await on_line(f"… console capped at {CONSOLE_CAP} lines — full output in {log_path}")
    code = await proc.wait()

    # parse whatever the tool produced, apply facts
    counts = {}
    if p.parser:
        fn = parsers.get(p.parser)
        if fn:
            parse_path = log_path
            if p.out_file:
                of = Path(p.out_file)
                of = of if of.is_absolute() else (work / of)
                if of.exists():
                    parse_path = str(of)
            facts = fn(output_path=parse_path, ctx=p.ctx)
            counts = apply_facts(engagement_id, asset_id, facts)

    status = "done" if code == 0 else "error"
    record(status, code)
    return {"status": status, "exit_code": code, "output_path": log_path,
            "facts": counts, "prepared": p}
