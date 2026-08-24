# RULE-SCHEMA — one unified fact → action engine

> Phase-1 deliverable (§1.5). Proposes the single rule model that **replaces both**
> `pipeline/web-recon.yaml` and `pipeline/node-actions.yaml`, per the user's decisions:
> **(1) merge into one KB**, **(2) keep the current tier model** (passive auto / active Run /
> exploit Approve), **(3) model Exploit-DB + nuclei + default-creds + CVE→exploit as first-class
> "search-a-KB" rules.**
>
> Design constraints (from `GAP-ANALYSIS.md §3d`): reuse the proven gating (ScopeGuard, tiers,
> done-filtering, templating); keep all 26 tests green; migrations additive.

---

## 1. Core idea

A **rule** is: *conditions over the fact store* → *an action (a command + parser)* → *what it
produces*, annotated with a tier and a vault link, and a **scope** that says where it attaches
(a graph node, the engagement, or both). The engine evaluates all rules against one fact store
with one done-set and returns **one frontier**: every relevant next step, each tagged runnable /
locked / done, node-local or engagement-level. This is the "given everything found so far, know
every next step" the handoff asks for.

This subsumes both current engines:
- a `web-recon.yaml` step = a rule with `scope: engagement` (attaches to the active asset);
- a `node-actions.yaml` action = a rule with `scope: node` (attaches to a matching node);
- a rule can be **both** (`scope: [node, engagement]`) — e.g. "run sqlmap on this param URL"
  is meaningful from the param node *and* from the target panel, defined once.

---

## 2. Fact store the rules read (upgraded per `GAP-ANALYSIS.md §2`)

Two additive stores on top of today's tables (no destructive schema change):

1. **`observations`** — the generic branch-on fact the thin model lacks:
   `id, engagement_id, asset_id, kind, name, value, class, meta(JSON), source, created`.
   Examples: `(kind=param, name=id, class=sqli, value=http://t/p?id=1)`,
   `(kind=tech, name=nginx, value=1.18)`, `(kind=cve, name=CVE-2021-41773, meta={product})`,
   `(kind=os, value=linux)`, `(kind=dns, name=MX, value=…)`, `(kind=waf, value=cloudflare)`,
   `(kind=auth-surface, class=jwt)`, `(kind=path, name=/admin, class=admin)`.
2. **`loot`** — reuse-oriented, kept separate for its lifecycle columns:
   `id, engagement_id, kind(cred|hash|key|token|secret), user, secret, service, where, cracked(bool), source, created`.

Existing tables (`assets, services, findings, artifacts, variables, scope`) stay as-is; the
richer facts either land in `observations` or as new **additive columns** where they belong to an
existing row (`findings.class`, `assets.os`). `services.version` is already present — rules just
start reading it.

The **done-set is unified**: a single `rule_runs(engagement_id, rule_id, node_id NULL-for-engagement,
status, output_path, ts)` table replaces the split `runs` (kept for history/back-compat) +
`node_runs`. "Done" = last status for `(rule_id, node_id)` is `done`. This is the one change that
actually fixes the dead-end (`GAP-ANALYSIS.md §3b`).

---

## 3. Condition grammar (superset of both today's grammars + the richer needs)

A rule's `when` is a list of predicates; **all must hold** (AND). `any_of:` sublists give OR.
Each predicate is `kind:selector[op value]`. The engine resolves them against the fact store for
the current (engagement, [node]) context.

| predicate | true when | replaces / new |
|---|---|---|
| `var:NAME` | variable NAME has a non-empty value | pipeline `var:` |
| `port:N` / `port:any` | a service on port N exists | pipeline `port:` |
| `service:NAME` / `service:any` | a service named NAME exists | pipeline `service:` |
| `artifact:KIND` | an artifact of that kind exists | pipeline `artifact:` |
| `finding:TEXT` | a finding whose title/location contains TEXT | pipeline `finding:` |
| `finding.class:CLASS` | a finding tagged class CLASS (sqli/xss/…) | **new** — the routing primitive |
| `obs:KIND` / `obs:KIND=VALUE` | an observation of kind (optionally value) exists | **new** |
| `obs.class:CLASS` | an observation with that class (e.g. `param.class:sqli`) | **new** — params fan-out |
| `tech:PRODUCT` / `version:PRODUCT OP X` | web-tech/service product present / version compare | **new** — CVE/CMS routing |
| `os:linux\|windows` | host OS known | **new** — privesc branch |
| `loot:KIND` / `has:cred` | loot of a kind exists | **new** — reuse edges |
| `node:TYPE` / `node.match:SELECTOR` | current node is of type / matches (svc aliases as today) | node-actions `when:` |
| `has:service\|host` | node carries a service/host | node-actions `has:` |
| `done:RULE_ID` | a prior rule completed (this node or engagement) | node-actions `done:` — now works across the *unified* done-set |
| `not:<predicate>` | negation | **new** (e.g. `not:done:x`, `not:finding.class:sqli`) |

Notes:
- `version:PRODUCT >= X` / `< X` enables "outdated framework → CVE" (DEP-MAP 1.20, 6.5).
- `done:` now spans node **and** engagement rules against one done-set — resolving overlap
  conflict `GAP-ANALYSIS.md §3b(1)`.
- The two `_need_met` functions collapse into one evaluator over this grammar.

---

## 4. Rule shape (YAML — one file replaces both)

```yaml
- id: sqlmap-test                     # unique
  title: "Test parameter for SQLi"
  scope: [node, engagement]           # attaches to param nodes AND the target panel
  when:                               # AND of predicates (see §3)
    - any_of: [var:PARAMURL, obs.class:sqli]
  attach:                             # optional per-scope node matcher (node scope only)
    node: {type: file, class: params} # or {type: svc, match: http}, etc.
  tier: active                        # passive | active | exploit  (unchanged semantics)
  cmd: 'sqlmap -u "$PARAMURL" --batch --level 2 --risk 1 --flush-session'
  parser: sqlmap_txt                  # → facts (now tags finding.class=sqli)
  produces: [finding.class:sqli, dbms-type]
  then: [sqlmap-enum, sqlmap-dump]    # ADVISORY co-pilot hint (now also rendered as graph edges)
  note: "Web/SQL-Injection"           # vault link
  rationale: "Probe the injectable param non-destructively."
```

Changes from today's two schemas:
- `scope` + `attach` replace the file-location-implies-scope convention. One file, explicit scope.
- `when` is the unified grammar; `needs`/`when` from both files map onto it mechanically.
- `then` becomes **live**: rendered as advisory edges/next-hints in the UI (today it's inert,
  `GAP-ANALYSIS.md §3b(3)`), while actual gating stays `when`-driven (deterministic).
- `produces` may name `finding.class:` / `obs:` so the map is self-documenting and testable.

Back-compat porting: every current step/action maps 1:1 (script-portable). `web-recon.yaml` step
→ `scope: engagement`; `node-actions.yaml` action → `scope: node` + its `when`/`type`.

---

## 5. "Search-a-KB" rule kind (the approved generalisation)

All four KB lookups share one shape (`DEPENDENCY-MAP.md §7.3`):
**known-artifact-in → static/offline DB match → ranked leads-out → verify manually.** Model as a
rule with `kind: kb-lookup` so the engine treats "leads" as *observations/co-pilot hints*, not
target-touching actions:

```yaml
- id: exploitdb-lookup
  kind: kb-lookup
  scope: [node, engagement]
  when: [service:any, version:any]        # or tech:any
  db: exploit-db                          # exploit-db | nuclei | default-creds | cve
  tier: passive                           # offline grep = passive; nuclei probes = active
  input: "{service} {version}"
  cmd: 'searchsploit --json "{service} {version}"'
  parser: searchsploit_json
  produces: [finding]                     # candidate leads, class=exploit-lead
  note: "Tools/searchsploit"
```

The four instances:
| db | input | tier | produces | status |
|---|---|---|---|---|
| `exploit-db` (searchsploit) | service+version | passive | exploit-lead findings | exists → reshape |
| `nuclei` (templates) | live host/URL | active | CVE/exposure findings | exists → reshape |
| `default-creds` | service+product | active | candidate `loot:cred` (try before brute) | **new** (small static map) |
| `cve` (version→CVE→PoC) | product+version | passive | `obs:cve` + exploit-lead | **new** (needs `cve` fact 2.5) |

`default-creds` and `cve` reuse the exact same machinery — only the `db` backend + parser differ.
This keeps the "operator-in-the-loop" contract: KB rules surface leads; weaponising them is a
separate `exploit`-tier rule the operator Approves.

---

## 6. Engine behaviour (one frontier)

`frontier(engagement, node?)` = for every rule whose `scope` includes the requested context and
whose `attach.node` matches (node scope) or whose asset context holds (engagement scope):
evaluate `when`; classify as **runnable** (all hold, not done / repeatable), **locked** (some
`when` unmet — shown as a co-pilot "what would unlock this" hint), or **done** (in unified
done-set). Order: phase → tier severity (as today). Reuse `executor.prepare` for the
ScopeGuard + templating + tier gate verbatim.

- **Board** shows the engagement frontier (all runnable + locked-with-rationale) = the
  comprehensive "where can we dig" the handoff wants.
- **Graph** keeps the per-node `av` badge, now computed from the unified frontier; `then` edges
  render as faint "leads-to" links so the fan-out is visible before running.
- **Edges**: keep the existing `edges` table (grown from produced facts via `_fact_node_id`) and
  additionally render `then:` as advisory edges. Decision: **edges stay engine-side, not a fact
  type** — simpler, and matches today's behaviour (`DATA-MODEL.md §2.1 delta`).

Auto-chain policy (decision confirmed): **unchanged.** Passive rules are auto-runnable; active
needs Run; exploit needs Approve. The engine widens the *visible* frontier but never auto-fires
active/exploit. (Optional future: auto-run passive→passive within a node — explicitly deferred.)

---

## 7. Migration path (Phase 2 preview, not to build yet)

1. Add `observations` + `loot` tables and `rule_runs`; additive columns `findings.class`,
   `assets.os` (via `_MIGRATIONS`). Keep `runs`/`node_runs` readable for history.
2. Implement one rule loader + one `when`-evaluator (merge the two `_need_met`), one
   `frontier()` reused by both `bridge.suggestions` and `bridge.node_actions`.
3. Port both YAMLs into `pipeline/rules.yaml` (mechanical) + add the DEP-MAP ⛔ rules that the new
   facts unblock (params classify→route, arjun, finding-class escalations, KB default-creds/CVE,
   web-fingerprint, per-port routing, and the network/post-exploit tier as scope allows).
4. Parsers for the new facts (classify-params, arjun, whatweb/httpx-tech, hashid/loot, dig-dns).
5. Tests: keep 26 green; add rule-chaining cases (params→sqli/xss offered; done drops across the
   unified set; KB-lookup produces leads; class-routing) + a live chain on `testphp.vulnweb.com`.

---

## 8. Open items to confirm at sign-off
- **`observations` generic table vs. a table per fact type.** Recommend the generic table +
  separate `loot` (§2). Confirm before schema work.
- **Depth of network/AD/cloud/post-exploit rules to encode now.** The full DEP-MAP §5 is large and
  mostly `exploit`-tier manual. Recommend: encode them as **co-pilot (locked/hint) rules** with
  vault links first (cheap, makes the frontier comprehensive), wire actual automation for the web
  path end-to-end, and stage network/cloud automation after. Confirm scope for Phase 2.
- **`then:` rendering** as advisory edges — confirm it's wanted on the graph (recommended: yes,
  it's what makes the fan-out visible).
