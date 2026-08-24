# GAP-ANALYSIS — vault-says vs app-does

> Phase-1 deliverable (§1.4). Three lists: (1) vault transitions the app can't chain,
> (2) facts the app can't capture/parse, (3) the two-rule-system overlaps/conflicts.
> Cross-refs: `DEPENDENCY-MAP.md` (the *App?* column tags each transition ✅/🟡/⛔),
> `DATA-MODEL.md §3–4` (the engines and the thin fact model).

Headline count from `DEPENDENCY-MAP.md`: of ~95 extracted transitions, roughly **10 are fully
encoded (✅), ~12 partial (🟡), and ~73 missing (⛔)**. The app covers the passive recon funnel
and a thin web-vuln stub; the entire post-first-contact depth (web-vuln fan-out, network/AD,
post-exploitation, cloud, KB lookups beyond searchsploit/nuclei) is absent.

---

## 1. Transitions in the vault, not encoded in the app

Grouped by cause. IDs reference `DEPENDENCY-MAP.md`.

### 1a. Missing because a routing fact is absent (the params dead-end and its siblings)
- **Param classification → vuln routing** (1.15, 4.1/4.9/4.16/4.21/4.39): the app extracts a
  params file but never classifies `id→sqli / q→xss / file→lfi / url→ssrf / uuid→idor`, so it
  can't route to the right test. `set-paramurl` picks *one* URL blindly; there is no fan-out.
- **Hidden-param discovery** (3.5): no `arjun` action; `param-names` is a dead artifact with no
  consumer.
- **Finding-class chaining** (4.2, 4.10, 4.13, 4.17, 4.22, 4.27, 4.30, 4.36): a confirmed finding
  doesn't unlock its class-specific escalation because findings are opaque title strings.

### 1b. Missing because the whole domain isn't wired (out of current web scope)
- **Network/SMB/AD** (5.1–5.14): only a single `smb-enum` step exists; no enum4linux, netexec
  spray/PtH, bloodhound, impacket roasting/secretsdump, no Golden Ticket chain.
- **Post-exploitation** (5.15–5.24): no shell/TTY/privesc/loot model at all.
- **Pivoting** (5.25–5.28) and **Cloud** (5.29–5.34): absent.
- **Auth surface** (3.6, 4.32–4.38): no hydra, JWT, or reset-flow actions.
- **API/GraphQL** (4.42–4.45), **CMDi** (4.39–4.41), **SSTI/XXE/SSRF/LFI/IDOR** (4.x): absent.

### 1c. Missing because the fingerprint/enum breadth is thin
- **Web fingerprinting** (1.17–1.21): no whatweb/wafw00f/CMS-scanner actions; `httpx` tech-detect
  output is discarded.
- **Active subdomain brute / vhost / AXFR** (1.3, 1.5, 1.7): only passive subfinder.
- **Per-port service routing** (2.5–2.14): ports are scanned but only 80/445 do anything; FTP/SSH/
  DB/RDP/mail/LDAP branches are unencoded.
- **Manual "always-check" probes** (3.4): `.git`/`.env`/robots not auto-surfaced except when ffuf
  happens to hit them.
- **Route-to-technique co-pilot links** (1.9, 3.6–3.10, 4.37, 5.24): the vault's "→ go read note X"
  hints aren't surfaced at all unless a tool is wired.

### 1d. Missing KB lookups (approved for modelling)
- **Default-credentials** (6.4): vault mandates "try defaults before brute" for SMB/SSH/DB/web
  panels — no such lookup exists.
- **CVE→exploit mapping** (6.5): `service.version` → CVE id → PoC is not modelled (no `cve` fact).
- **Hash-format → crack-mode** (6.6): no `hashid`/crack action (no loot model).

---

## 2. Facts the app can't currently capture or parse

The thin fact model (`DATA-MODEL.md §4.2`). Each row = a new fact type / column / parser to add
in Phase 2, ordered by leverage (how many ⛔ transitions it unblocks).

| # | missing fact | unblocks (DEP-MAP) | producer to add | representation proposal |
|---|---|---|---|---|
| 2.1 | **param name + class** | 1.15, 3.5, 4.1/4.9/4.16/4.21/4.39, params dead-end | classify parser over params file; `arjun` parser | `params` table or `finding`-like `observation(kind=param, name, class, url)` |
| 2.2 | **finding class** (sqli/xss/idor/ssrf/lfi/ssti/xxe/cmdi/jwt) | all 4.x escalations | tag in each web parser | `findings.class` column (additive) |
| 2.3 | **web-tech / CMS / framework + version** | 1.6, 1.17–1.20, 6.5 | whatweb / httpx `-td` parser | `observation(kind=tech, product, version)` |
| 2.4 | **service version as a first-class match key** | 2.3, 6.2, 6.5 | already in `services.version` — needs *rules that read it* | reuse column; add `version-match` condition |
| 2.5 | **CVE id** | 2.4, 2.13, 6.5 | nuclei/searchsploit/whatweb parser | `observation(kind=cve, id, product)` |
| 2.6 | **OS / distro** | 5.16 vs 5.19 branch, 2.x | nmap `-O` / smb-os-discovery parser | `assets.os` column or `observation(kind=os)` |
| 2.7 | **credential / hash / secret (loot)** | 4.6, 4.7, 5.5, 5.11, 5.23, 6.6 | sqlmap-dump / secretsdump / grep-loot parser | `loot` table (`kind=cred\|hash\|key`, `user`, `secret`, `where`, `cracked`) — reuse `variables scope=loot` is too weak |
| 2.7b | **auth surface** (login/JWT/API) | 3.6, 4.32–4.38, 4.42 | content-discovery / httpx parser | `observation(kind=auth-surface, sub=login\|jwt\|api)` |
| 2.8 | **DNS records** (MX/TXT/NS) + zone-transfer | 1.2, 1.3 | dig parser (structured) | `observation(kind=dns, rr, value)` |
| 2.9 | **WAF** | 1.21 | wafw00f parser | `observation(kind=waf, vendor)` |
| 2.10 | **shell/session + privilege** | 5.15–5.24 | (post-exploit; likely manual-marked) | `observation(kind=shell, host, os, priv)` |
| 2.11 | **cloud: bucket / IMDS cred / IAM perm** | 4.18, 5.29–5.34 | aws-cli / SSRF parser | `observation(kind=cloud, sub=bucket\|cred\|perm)` |
| 2.12 | **path tag** (`/admin`,`/api`,`upload`,`.git`) | 1.13, 3.6–3.10 | classify in ffuf/gau parsers | `artifacts`/`findings` tag or `observation(kind=path, tag)` |

**Design implication:** rather than a new table per type, the recurring shape is a generic
**`observations`** table (`kind`, `key`, `value`, `class`, `asset_id`, `meta` JSON) that the rule
grammar can match on — with `loot` kept as its own table because it has reuse-specific columns
(`cracked`, `where`, `service`). `RULE-SCHEMA.md §2` proposes exactly this.

---

## 3. The two-rule-system overlap (pipeline vs node-actions)

This is the structural defect behind "the chain dead-ends." Verified in `DATA-MODEL.md §3`.

### 3a. What overlaps
Both engines encode the *same* dependency knowledge in different dialects:
- SQLi/XSS exist **twice**: `web-recon.yaml` has `sqlmap-test`/`dalfox-scan`/`sqlmap-dump`
  (target-level, gated on `var:PARAMURL`), and `node-actions.yaml` has `find:sqlmap-dump`
  (node-level, gated on `finding when:sql` + `var:PARAMURL`). Two half-definitions of one chain.
- `searchsploit` version-matching lives only node-level (`svc:match-exploits`); `nuclei`/`ffuf`
  live in **both**. The operator sees different "next steps" depending on which panel they look at.

### 3b. Where they conflict / leak
1. **Two done-sets that don't see each other.** A step run from the target panel writes `runs`;
   the "same" action run from a node writes `node_runs`. Completing one does **not** drop the
   other. Re-offers and dead-ends both stem from this.
2. **Two incompatible condition grammars.** `pipeline._need_met` understands
   `var/port/service/artifact/finding`; `node_actions._need_met` understands `done/var/has`.
   Neither can express the other's conditions (e.g. a node action can't gate on `port:445`; a
   pipeline step can't gate on `done:<other-step>`).
3. **`then:` is dead metadata.** `web-recon.yaml` steps carry a `then: [ids]` list meant to be the
   vault's "→ Дальше," but **nothing reads it** — chaining is actually driven by `needs`
   re-evaluation. So the one place that looks like the dependency graph is inert.
4. **The dead-end itself is a hand-off gap.** `set-paramurl` (node-level) sets `$PARAMURL`; the
   consumer (`sqlmap-test`) is target-level and only appears in a *different* UI panel, and only
   if `$PARAMURL` is scoped to the active asset. From the graph node the operator was on, the
   frontier looks empty.
5. **Scope of "next" differs.** Node-actions answer "what next *on this node*"; the suggester
   answers "what next *for this target*." Neither answers the handoff's actual requirement:
   "given **everything** found so far, what are **all** relevant next steps." Loot-reuse (a fact
   that should light up actions across many nodes) fits neither cleanly.

### 3c. Consequence
There is **no single frontier**. "What next" is scattered across two panels with two grammars and
two done-sets, so real chains fall through the seams — exactly the reported symptom. The fix is a
single fact-store-driven rule engine where a rule may attach to a node, the engagement, or both,
computed once over one done-set. That is `RULE-SCHEMA.md`.

### 3d. What must NOT change while unifying (regression fence — Phase 2)
- `ScopeGuard.check_command` behaviour (host allowlist) — 8 scope tests.
- Tier gating: `passive` auto, `active`→Run, `exploit`→Approve — executor + node_actions tests.
- Result-aware done-filtering (a completed step drops out) — must hold in the *unified* done-set.
- Console cap (400) + ordered streaming, graph flicker fix (stable node ids).
- Variable templating safety (`missing`/`unsafe` detection) — variables tests.
All 26 `tests/test_core.py` stay green; the unified engine reuses this proven gating logic.
