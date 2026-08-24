# DATA-MODEL — how ReconCockpit stores state and gates "what next" *today*

> Phase-1 audit deliverable (§1.1 + §1.2 of `HANDOFF-KB.md`). **Verified against the code**
> (`app/db.py`, `app/facts.py`, `app/parsers/*`, `app/pipeline.py`, `app/node_actions.py`,
> `app/executor.py`, `app/bridge.py`), not copied from the handoff. Where the handoff and the
> code disagree, the code wins and the delta is called out.

---

## 1. The SQLite schema (`app/db.py`)

One file DB at `data/cockpit.db`. Foreign keys ON, additive migrations only (`_MIGRATIONS`).
Ten tables:

| table | grain | key columns | written by | read by |
|---|---|---|---|---|
| `engagements` | one per engagement | `name` (unique), `work_root` | `bridge.create_engagement`, `seed` | everything (scoped by `engagement_id`) |
| `scope` | one per allowlist entry | `kind` (domain\|cidr\|ip), `value` | `create_engagement`, **`facts` (auto-authorise resolved IP)** | `scope.guard_for` |
| `assets` | one per target host | `kind` (domain\|subdomain\|host\|ip), `value` (unique/eng), `status`, `active` | `create_engagement`, `facts`, `add_asset` | suggester, graph, node-actions |
| `variables` | one `$VAR` | `scope` (target\|global\|loot), `key`, `value`, nullable `asset_id` | `set_var`, `facts` | `variables.context_for`, templating |
| `services` | one open port | `port`, `proto`, `name`, `product`, `version` | `facts` (from nmap) | suggester (`port:`/`service:`), graph, `$PORTS` |
| `findings` | one vuln/observation | `title`, `severity`, `status`, `tool`, `location` | `facts` | suggester (`finding:`), graph, findings drawer |
| `artifacts` | one output file of interest | `path` (unique/eng), `kind`, `lines` | `facts` | suggester (`artifact:`), graph (file nodes) |
| `runs` | one pipeline-step execution | `step_id`, `status`, `output_path` | `executor.run` | suggester **done-set** (`status='done'`) |
| `timeline` | one log line | `kind` (ok\|warn\|find\|error), `message` | `db.log`, `facts` | timeline drawer |
| `edges` | one explicit graph edge | `src`, `dst` | `node_actions.run` | graph rendering |
| `node_runs` | one node-action execution | `node_id`, `action_id`, `status`, `output_path` | `node_actions.run` (`_record`) | node-action **done-set**, node history |

**Delta vs handoff §2:** the handoff lists the tables correctly but implies a single "done"
concept. There are in fact **two independent done-sets**: `runs.status='done'` (per pipeline
step, keyed by `step_id`) and `node_runs.status='done'` (per node action, keyed by
`node_id`+`action_id`). They never cross-reference. This is the root of the split-engine problem
(see `GAP-ANALYSIS.md §3`).

---

## 2. The fact pipeline (`app/parsers/*` → `app/facts.py`)

A parser turns raw tool output into a list of **tool-agnostic fact dicts**; `facts.apply_facts`
is the *only* place those become durable rows (with `INSERT OR IGNORE` dedup + a timeline line).

### 2.1 Fact types `apply_facts` actually handles
Exactly **six**: `service`, `asset`, `artifact`, `finding`, `scope`, `var`.

```
{"type":"service",  "port":80, "proto":"tcp", "name":"http", "product":"nginx", "version":"1.18"}
{"type":"asset",    "kind":"subdomain", "value":"api.acme.corp", "source":"subfinder", "status":"new"}
{"type":"artifact", "path":".../params.txt", "kind":"params", "lines":42}
{"type":"finding",  "title":"SQL injection", "severity":"High", "location":"/p?id=", "tool":"sqlmap"}
{"type":"scope",    "kind":"ip", "value":"203.0.113.10"}     # auto-authorise resolved in-scope IP
{"type":"var",      "key":"PARAMURL", "value":"http://t/p?id=1", "scope":"target"}
```

**Delta vs handoff §2:** the handoff says `apply_facts` handles `... var, scope, edge`. It does
**not** handle `edge`. Edges are created separately inside `node_actions.run`, which walks the
returned facts, computes a child node id via `_fact_node_id`, and inserts `edges(src=node, dst=child)`
directly. So "edge" is an emergent side effect of node-actions, **not** a fact type. The unified
engine should decide whether edges become first-class (see `RULE-SCHEMA.md §6`).

### 2.2 What each registered parser emits (`parsers/__init__.py`, 15 entries)

| parser | tool | emits |
|---|---|---|
| `nmap_xml` | nmap | `service` (open ports only, +product/version) |
| `subfinder` | subfinder | `asset:subdomain` + `artifact:subs` |
| `dig_a` | dig | `var:IP` (+ `scope:ip`) |
| `httpx_json` | httpx | `asset:subdomain` (live) + `artifact:live` |
| `ffuf_json` | ffuf | `artifact:ffuf` + `finding` (promotes sensitive paths e.g. `.git`→High) |
| `nuclei_jsonl` | nuclei | `finding` (severity mapped from template) |
| `sqlmap_txt` | sqlmap | `finding` (SQLi, High) — guards against the "not injectable" line |
| `dalfox_json` | dalfox | `finding` (XSS) |
| `searchsploit_json` | searchsploit | `finding`(s) — Exploit-DB matches (the one existing KB-lookup) |
| `generic_lines` | any | `artifact:output` (line count only) |
| `node_resolve` | dig (node) | `asset:host` + `scope:ip` |
| `node_paramsfile` | grep (node) | `artifact:params` |
| `node_sensitive` | grep (node) | `artifact:sensitive` |
| `node_paramnames` | grep (node) | `artifact:param-names` |
| `node_set_paramurl` | head (node) | `var:PARAMURL` (target scope) |

**Observation:** every parser collapses into one of six fact types. Rich structure the
methodology branches on (OS string, CMS name, CVE id, DBMS type, the *list* of param names,
a credential pair) is either dropped or flattened into a `finding.title` / `artifact.kind`
string. This is the "thin fact model" the handoff names — quantified in §4 below and in
`GAP-ANALYSIS.md §2`.

---

## 3. The two gating engines (side by side)

Both answer "given the facts, what steps are available?" — but with different scope, grammar,
done-source, and output surface. This duplication is the central thing `RULE-SCHEMA.md` unifies.

| | **`pipeline.suggest`** (`pipeline.py`) | **`node_actions.applicable`** (`node_actions.py`) |
|---|---|---|
| unit of work | `Step` (from `pipeline/web-recon.yaml`) | `NodeAction` (from `pipeline/node-actions.yaml`) |
| scope | the **active asset** (whole target) | **one graph node** (domain/sub/svc/file/find) |
| condition grammar | `needs: [var:X, port:N, service:x, artifact:k, finding:x]` — **all must hold** | `when:` (node match) **+** `needs: [done:id, var:X, has:service\|host]` |
| "done" source | `runs` table, `status='done'`, by `step_id` | `node_runs` table, `status='done'`, by `node_id`+`action_id` |
| re-offer after done? | never (dropped once `step_id` in done-set) | dropped unless `repeatable: true` |
| forward chaining | implicit — a step declares `then: [ids]` (advisory only; **not enforced**, purely UI hint) | implicit via `needs: done:<id>` on the same node |
| ordering | phase order, then tier severity | file order within node-type |
| surfaced in UI as | `bridge.suggestions()` → the target suggestions panel | `bridge.node_actions()` → per-node action list + `av` badge on graph |

Key mechanics verified in code:

- **`suggest`** (`pipeline.py:105`) gathers state via `gather_state` (vars with non-empty value,
  ports, service names, artifact kinds, finding text blobs, done step-ids), then returns every
  not-done step whose `needs` all pass `_need_met`. `then:` is metadata only — nothing reads it
  to drive chaining; it is displayed as the vault's "→ Дальше" hint.
- **`applicable`** (`node_actions.py:124`) resolves the node's `asset_id`, computes the node's
  done-set, and returns actions passing `_when_ok` **and** not-done-unless-repeatable **and**
  all `needs` (`_need_met` here understands `done:`/`var:`/`has:`). Note `_need_met` is a
  **different function** from the pipeline's, with a **different grammar**.
- **`available_count`** feeds the graph node badge (`bridge.graph` sets `n["av"]`), so a node
  visually shows "how many next steps are runnable here."

### 3.1 Risk tiers (shared, `config.TIERS`)
`passive` → auto-runnable · `active` → needs **Run** · `exploit` → needs **Approve**
(`executor.run` / `node_actions.run` both gate `tier == exploit` behind `approve=True`).
On top sits `ScopeGuard` (`scope.py`) — a hard allowlist barrier that refuses any command whose
extracted hosts aren't in `scope`. **These two mechanisms are correct and must be preserved
verbatim in Phase 2** (covered by the 26 tests).

---

## 4. Fact / observation taxonomy (§1.2)

Every observation the methodology branches on, from the vault extraction (see `DEPENDENCY-MAP.md`).
Column **stored today** = can the current schema hold it losslessly.

### 4.1 Captured today (lossless)
| observation | produced by | representation today |
|---|---|---|
| domain / IP / subdomain / host | scope, dig, subfinder, httpx | `assets.kind`+`value` |
| open port | nmap | `services.port` |
| service name | nmap | `services.name` |
| live-host (web) | httpx | `assets` (status live) + `artifact:live` |
| artifact file (by kind) | grep/gau/ffuf | `artifacts.kind` ∈ {subs, live, params, sensitive, param-names, ffuf, output} |
| finding / vuln (as a title string) | ffuf, nuclei, sqlmap, dalfox, searchsploit | `findings.title`+`severity`+`location` |
| `$VAR` (IP, URL, PARAMURL, PORTS…) | dig, node_set_paramurl, user | `variables` |
| resolved-IP authorisation | dig/node_resolve | `scope` row (auto) |

### 4.2 Branched-on but NOT captured (thin-model gaps — full list in `GAP-ANALYSIS.md §2`)
| observation | methodology branches on it for… | today |
|---|---|---|
| **service version / product** (structured) | version → searchsploit/CVE | stored in `services.version` but **no rule reads it** |
| **OS / distro** | Linux vs Windows privesc path | not captured |
| **web-tech / CMS / framework + version** | wpscan/joomscan/CVE route | not captured (no whatweb/httpx-tech parser) |
| **CVE id** | CVE → exploit lookup | not a type (buried in finding title) |
| **param name(s)** (as a set) | pick injectable → arjun/sqlmap/dalfox | only a line-count `artifact`; names not modelled |
| **injectable/parameter class** (id→SQLi, q→XSS, file→LFI, url→SSRF) | route to the right vuln test | not captured |
| **DBMS type** | SQLi syntax / dump path | not captured (flattened into finding title) |
| **credential / hash / secret** (loot) | crack → reuse on SSH/SMB/login | no table; `variables scope=loot` exists but unused by rules |
| **auth surface** (login form / JWT / API) | hydra / jwt attacks / API tests | not captured |
| **DNS record** (MX/TXT/NS/CNAME) + zone-transfer | SaaS pivots / AXFR dump | dumped into `artifact:output` text only |
| **shell / session obtained** | post-exploit → privesc → pivot | not captured (out of current web scope) |
| **cloud: bucket / IMDS creds / IAM perms** | cloud escalation | not captured |
| **WAF detected** | payload tampering strategy | not captured |

---

## 5. Data-flow summary (one run)

```
UI (frontend/index.html)
  → bridge.run_step / run_node_action           (js_api)
    → executor.prepare / node_actions.prepare    resolve $VARS, ScopeGuard check, tier gate
    → subprocess (streamed, console cap 400)      output → log file in $WORK
    → parsers.get(name)(output)                   raw → [fact dicts]
    → facts.apply_facts(eid, asset_id, facts)     dedup INSERT + timeline
    → (node path only) edges from _fact_node_id   grow the graph
  → next suggest()/applicable() recompute the frontier from the new facts
```

The engine is already correctly **fact-driven and deterministic**; the weakness is purely that
(a) the fact vocabulary is too coarse to branch on, and (b) two rule systems compute the frontier
with incompatible grammars. Both are addressed in `RULE-SCHEMA.md`.
