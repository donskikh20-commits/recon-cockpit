"""Central paths and constants. Pure stdlib, no side effects on import besides dir creation."""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("RECON_DATA", BASE_DIR / "data"))
DB_PATH = DATA_DIR / "cockpit.db"
PIPELINE_DIR = BASE_DIR / "pipeline"
FRONTEND_DIR = BASE_DIR / "frontend"

# Where per-engagement work files land ($WORK in the vault convention: ~/engagements/<domain>)
ENGAGEMENTS_ROOT = Path(os.environ.get("RECON_ENGAGEMENTS", Path.home() / "engagements"))

# Risk tiers, ordered. Executor gates on these.
TIER_PASSIVE = "passive"   # no packets to target beyond DNS/OSINT — auto-runnable
TIER_ACTIVE = "active"     # touches the target — needs an explicit Run
TIER_EXPLOIT = "exploit"   # destructive / gains access — needs explicit Approve
TIERS = (TIER_PASSIVE, TIER_ACTIVE, TIER_EXPLOIT)

DATA_DIR.mkdir(parents=True, exist_ok=True)
