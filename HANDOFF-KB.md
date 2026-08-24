# Handoff: Knowledge-Base Dependency Engine

> **Purpose of this doc.** Hand a self-contained, two-phase task to a fresh session:
> turn ReconCockpit's shallow, ad-hoc "next step" logic into a **comprehensive
> fact → action dependency web sourced from the Pentest-Vault**, so that after any
> result the tool always knows every relevant next move ("found X → dig here and here").
>
> Split required by the user: **Phase 1 = audit & model (design, no code)**, then
> **Phase 2 = integration (implementation)**. Do Phase 1 fully and get sign-off before Phase 2.

---

## 1. Why this task exists (the problem)

The app already runs tools, parses output into facts, and suggests steps. But the
"what next" logic is **shallow and split across two parallel systems**, so real runs
dead-end. Concrete symptom from a live run: after `extract-params` produced a params
file, **it wasn't clear what to do next** — the chain stops instead of fanning out into
"analyse params → pick injectable → test SQLi/XSS → …".

Root causes:
- **Two disconnected rule systems.** `pipeline/web-recon.yaml` (main suggester, per
  *active target*) and `pipeline/node-actions.yaml` (per *graph node*) encode overlapping
  but inconsistent logic. Neither is the single source of truth for "given everything
  found so far, what are ALL the relevant next steps".
- **Thin fact model.** We capture assets/services/findings/artifacts/vars, but NOT the
  things the methodology branches on: OS, web tech/CMS, CVE ids, structured param names,
  auth surfaces, creds/loot relationships, DNS records, etc.
- **Rules are hand-written and sparse**, not derived from the actual knowledge base
  (`../Pentest-Vault`, 76 notes) whose "→ Дальше в зависимости от результата" sections
  ARE a dependency graph waiting to be extracted.

**Goal:** a vault-sourced dependency model where every observation type maps to its
downstream actions, implemented as one coherent engine, surfaced in the UI (board +
graph) so the operator always sees the full frontier of "where we can dig next".

---

## 2. Current architecture (so you can ramp fast)

App: local desktop (pywebview) + Python core, no server. Run: `./desktop.sh`.
Tests: `.venv/bin/python -m unittest tests.test_core` (26 passing).

Core (UI-agnostic), under `app/`:
- `db.py` — SQLite schema + helpers. Tables: `engagements, scope, assets, variables,
  services, findings, artifacts, runs, timeline, edges, node_runs`.
- `scope.py` — ScopeGuard (allowlist; refuses out-of-scope hosts). Token-based host extraction.
- `variables.py` — `$VAR` context (target/global/loot scopes) + safe templating.
- `pipeline.py` — loads `pipeline/*.yaml`; **`suggest(eid, asset_id)`** = the main
  condition-gated suggester (grammar: `var:X`, `port:N`, `service:x`, `artifact:k`,
  `finding:x`; steps have `needs`/`then`). Per **active target**.
- `node_actions.py` — the **per-node** engine (this session's rework): `applicable()`
  (what's runnable now), `relevant()` (runnable + history), gating via `when` / `needs`
  (`done:<id>`, `var:X`, `has:service|host`) / `repeatable`. Grows the graph via `edges`.
- `parsers/` — tool output → tool-agnostic **facts**. Registry in `parsers/__init__.py`.
  Fact types handled by `facts.apply_facts`: `service, asset, artifact, finding, var,
  scope, edge`.
- `executor.py` — resolve → scope-check → run (stream, capped) → parse → apply facts. Risk
  tiers: `passive`(auto) / `active`(Run) / `exploit`(Approve).
- `bridge.py` — pywebview `js_api`: exposes the core to `frontend/index.html`
  (`engagements/…/graph/suggestions/node_actions/run_step/run_node_action/read_output`).
- `desktop.py` — native window; loads `frontend/index.html`, `js_api=Api`.

Knowledge/rules today:
- `pipeline/web-recon.yaml` — ~12 steps (recon → scan → content → web-vulns → exploitation).
- `pipeline/node-actions.yaml` — per node-type actions (domain/sub/svc/file/find), with the
  new `needs`/`repeatable` chaining.

**The `../Pentest-Vault` Obsidian base is the real knowledge source.** Its Methodology,
Recon, Web, Network, Cloud, Tools notes each end with "→ Дальше в зависимости от
результата" — that prose IS the dependency graph to extract.

---

## 3. Phase 1 — Audit & Model  *(design only, NO code)*

Objective: produce the single source of truth the engine will run on. Deliverables are
documents/specs committed under `recon-cockpit/docs/`.

### 1.1 Document how our data model works today
Write `docs/DATA-MODEL.md`: every table, every fact type, what each parser emits, how
`suggest()` and `node_actions.applicable()` gate. (Half of it can be lifted from §2, but
verify against code — do not trust this doc.) This is the "how our DB works" the user asked for.

### 1.2 Define the fact / observation taxonomy
Enumerate EVERY observation the methodology branches on, not just what we store today.
Minimum set to consider: host/IP, subdomain, open port, service+version, OS,
web-tech/CMS/framework, URL, param name, auth surface (login/JWT/API), file/artifact
(by kind: urls/params/js/backup/config), finding/vuln (by class), CVE id, credential/loot,
DNS record, cloud-metadata/bucket. For each: what produces it, how it's represented.

### 1.3 Extract the vault's dependency graph
Go through `../Pentest-Vault` note by note and capture every "→ Дальше" transition into a
structured table `docs/DEPENDENCY-MAP.md`:

| when (fact/condition) | → action(s) | produces | vault note | tier |
|---|---|---|---|---|

Cover at least: Methodology/1-5, Recon/*, Web/* (SQLi/XSS/IDOR/SSRF/LFI/SSTI/XXE/auth),
Network/* (SMB/AD/pivoting), Tools/*, Cloud. The params dead-end must resolve into a real
chain here (params → names/sort → pick → sqlmap/dalfox/arjun → confirm → dump).

### 1.4 Gap analysis
`docs/GAP-ANALYSIS.md`: vault-says vs app-does. Three lists: (a) transitions in the vault
not encoded in the app, (b) facts the app can't currently capture/parse (e.g. OS, CMS,
CVE, param names), (c) the two-rule-system overlaps/conflicts (pipeline vs node-actions).

### 1.5 Propose the unified model
`docs/RULE-SCHEMA.md`: one rule schema that replaces BOTH yaml files (or a justified
reason to keep them separate). A rule = condition(s) on the fact store → action(s) →
produces, attachable to a node and/or the engagement, with tier + vault link. Include the
richer condition grammar needed (version match, tech match, CVE lookup, "has param",
"has cred", etc.). Decide how "search a knowledge DB" rules fit (searchsploit is the
existing example; generalise: exploit-DB, nuclei templates, default-creds, vault techniques).

**Exit criterion for Phase 1:** DEPENDENCY-MAP + GAP-ANALYSIS + RULE-SCHEMA reviewed and
approved by the user. No code yet.

---

## 4. Phase 2 — Integration  *(implementation)*

Build only what Phase 1's approved schema specifies. Suggested order:

1. **Fact model upgrade** — schema + parsers to capture the missing facts identified in
   1.4 (OS, tech/CMS via whatweb/httpx, CVE ids, structured param names, creds, DNS).
   Keep migrations additive (see `_MIGRATIONS` in `db.py`).
2. **Unified rule engine** — implement the RULE-SCHEMA; port existing `web-recon.yaml`
   and `node-actions.yaml` content into it; keep the proven `needs`/`done` gating
   (reuse `pipeline.suggest` / `node_actions.applicable` logic — it works, 26 tests green).
3. **New/expanded rules** — encode the DEPENDENCY-MAP so chains actually fan out
   (params, service→exploit, finding→verify→exploit, OS→privesc leads, etc.).
4. **UI** — surface the full frontier: node `av` indicator already exists; extend so the
   operator sees "what next" comprehensively on both board and graph; keep console/output.
5. **Tests** — extend `tests/test_core.py` with rule-chaining cases (found X ⇒ Y,Z offered;
   done ⇒ drops; gap cases). Verify a real end-to-end chain on `testphp.vulnweb.com`.

**Do not** regress: scope-guard, risk-gates (exploit→Approve), console cap/ordering,
result-aware done-filtering, graph flicker fix. All are covered by existing behaviour/tests.

---

## 5. Open decisions for the user (surface early in Phase 1)
- Merge `web-recon.yaml` + `node-actions.yaml` into one KB, or keep target-level vs
  node-level split? (Recommend: merge — one dependency web, rendered both on board and graph.)
- How far to auto-chain vs keep operator-in-the-loop (co-pilot). Current default: passive
  auto-runnable, active=Run, exploit=Approve. Keep.
- Scope of "knowledge DBs" to integrate now (Exploit-DB via searchsploit is in; nuclei is
  in; add default-creds? CVE→exploit mapping?).

## 6. Pointers
- Knowledge source: `../Pentest-Vault/` (esp. each note's "→ Дальше" section; `00-Index.md`).
- Current rules: `pipeline/web-recon.yaml`, `pipeline/node-actions.yaml`.
- Engine logic to reuse: `app/pipeline.py::suggest`, `app/node_actions.py::applicable`.
- Facts: `app/facts.py`, `app/parsers/`.
- Run app: `./desktop.sh`. Run tests: `.venv/bin/python -m unittest tests.test_core`.
- Live demo engagements in DB: `acme.corp` (seed), `scanme`, `vulnweb` (testphp.vulnweb.com).
