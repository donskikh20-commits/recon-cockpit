"""Target-level suggester — now a thin adapter over the unified engine (app/engine.py).
Reads the merged pipeline/rules.yaml, takes rules whose scope includes 'engagement'
(and aren't co-pilot hints), and answers: given the facts collected for the active
target, which steps become available? Gating (grammar + done-set) lives in engine.

Kept as a module (not folded into engine) because executor + tests + bridge import
`Step` / `load_pipeline` / `suggest` by name.
"""
from dataclasses import dataclass, field

from . import engine
from .config import PIPELINE_DIR, TIERS


@dataclass
class Step:
    id: str
    phase: str
    title: str
    tier: str = "active"
    needs: list = field(default_factory=list)   # = rule.when (unified grammar)
    cmd: str = ""
    parser: str | None = None
    produces: list = field(default_factory=list)
    then: list = field(default_factory=list)
    note: str | None = None
    rationale: str | None = None


def _step_from_rule(r) -> Step:
    return Step(id=r.id, phase=r.phase, title=r.title, tier=r.tier, needs=r.when,
                cmd=r.cmd, parser=r.parser, produces=r.produces, then=r.then,
                note=r.note, rationale=r.rationale)


def load_pipeline(directory=PIPELINE_DIR) -> dict:
    """Engagement-scoped, runnable steps keyed by id (hints excluded — they're leads)."""
    return {r.id: _step_from_rule(r) for r in engine.load_rules(directory)
            if "engagement" in r.scope and not r.hint}


def gather_state(engagement_id: int, asset_id: int | None) -> dict:
    return engine.gather_state(engagement_id, asset_id)


def suggest(engagement_id: int, asset_id: int | None, steps: dict | None = None) -> list:
    """Steps whose `when` holds and that haven't completed, ordered by phase then tier."""
    steps = steps if steps is not None else load_pipeline()
    st = engine.gather_state(engagement_id, asset_id)
    done = engine.done_engagement(engagement_id, asset_id)
    phase_order: dict = {}
    for s in steps.values():
        phase_order.setdefault(s.phase, len(phase_order))
    out = [s for s in steps.values()
           if s.id not in done and engine.evaluate(s.needs, st)]
    out.sort(key=lambda s: (phase_order.get(s.phase, 99), TIERS.index(s.tier)))
    return out


def leads(engagement_id: int, asset_id: int | None) -> list:
    """Co-pilot 'what next' hints (hint rules whose `when` holds) — no command to run,
    just the relevant vault technique to surface. Makes the frontier comprehensive."""
    st = engine.gather_state(engagement_id, asset_id)
    out = []
    for r in engine.load_rules():
        if not r.hint or "engagement" not in r.scope:
            continue
        if engine.evaluate(r.when, st):
            out.append({"id": r.id, "title": r.title, "note": r.note,
                        "rationale": r.rationale, "tier": r.tier})
    return out
