"""Core-engine tests: scope guard, variable templating, nmap parsing, pipeline suggester.
Run: .venv/bin/python -m unittest tests.test_core"""
import os
import tempfile
import unittest
from pathlib import Path

# point the app at a throwaway data dir BEFORE importing app modules
_TMP = tempfile.mkdtemp(prefix="cockpit-test-")
os.environ["RECON_DATA"] = _TMP

from app import db  # noqa: E402
from app.scope import ScopeGuard  # noqa: E402
from app.variables import substitute, set_var, context_for  # noqa: E402
from app.parsers import nmap_xml  # noqa: E402
from app.pipeline import load_pipeline, suggest, leads  # noqa: E402
from app import executor, engine, node_actions  # noqa: E402
from app.facts import apply_facts  # noqa: E402
from app.parsers import web_parsers  # noqa: E402

SAMPLE_XML = str(Path(__file__).parent / "sample_nmap.xml")
SCOPE = [{"kind": "domain", "value": "*.acme.corp"},
         {"kind": "cidr", "value": "203.0.113.0/24"},
         {"kind": "ip", "value": "198.51.100.7"}]


def reset_db():
    if db.DB_PATH.exists():
        db.DB_PATH.unlink()
    db.init_db()


class TestScope(unittest.TestCase):
    def setUp(self):
        self.g = ScopeGuard(SCOPE)

    def test_domain_and_subdomain(self):
        self.assertTrue(self.g.host_allowed("acme.corp"))
        self.assertTrue(self.g.host_allowed("api.acme.corp"))
        self.assertFalse(self.g.host_allowed("evil.com"))
        self.assertFalse(self.g.host_allowed("acme.corp.evil.com"))

    def test_cidr_and_ip(self):
        self.assertTrue(self.g.host_allowed("203.0.113.10"))
        self.assertTrue(self.g.host_allowed("203.0.113.255"))
        self.assertFalse(self.g.host_allowed("203.0.114.1"))
        self.assertTrue(self.g.host_allowed("198.51.100.7"))
        self.assertFalse(self.g.host_allowed("8.8.8.8"))

    def test_localhost_always_ok(self):
        self.assertTrue(self.g.host_allowed("localhost"))
        self.assertTrue(self.g.host_allowed("127.0.0.1"))

    def test_command_allow_and_block(self):
        ok, off = self.g.check_command("nmap -p- -Pn 203.0.113.10 -oX out.xml")
        self.assertTrue(ok)
        self.assertEqual(off, [])
        ok, off = self.g.check_command("curl http://evil.com/x && nmap 8.8.8.8")
        self.assertFalse(ok)
        self.assertIn("evil.com", off)
        self.assertIn("8.8.8.8", off)

    def test_wordlist_filename_not_a_host(self):
        ok, off = self.g.check_command("ffuf -w raft-medium.txt -u http://acme.corp/FUZZ")
        self.assertTrue(ok, off)

    def test_output_files_not_hosts(self):
        # regression: .jsonl / .xml output paths must not be mistaken for out-of-scope hosts
        ok, off = self.g.check_command("httpx -json -l ~/eng/acme.corp/subs.txt -o ~/eng/acme.corp/subs-live.jsonl")
        self.assertTrue(ok, off)
        ok, off = self.g.check_command("nmap -oX /tmp/deep.xml -Pn 203.0.113.10")
        self.assertTrue(ok, off)

    def test_bare_domain_arg_still_checked(self):
        ok, off = self.g.check_command("subfinder -d evil.com -silent")
        self.assertFalse(ok)
        self.assertIn("evil.com", off)


class TestVariables(unittest.TestCase):
    def test_substitute_ok(self):
        ctx = {"IP": "203.0.113.10", "WORK": "/w"}
        res, missing, unsafe = substitute("nmap $IP -oX $WORK/a.xml", ctx)
        self.assertEqual(res, "nmap 203.0.113.10 -oX /w/a.xml")
        self.assertEqual(missing, [])
        self.assertEqual(unsafe, [])

    def test_missing_reported(self):
        res, missing, unsafe = substitute("nmap $IP -p $PORTS", {"IP": "1.2.3.4"})
        self.assertEqual(missing, ["PORTS"])

    def test_unsafe_value_flagged(self):
        res, missing, unsafe = substitute("nmap $IP", {"IP": "1.1.1.1; rm -rf /"})
        self.assertIn("IP", unsafe)

    def test_context_merge_and_derived_work(self):
        reset_db()
        with db.cursor() as c:
            c.execute("INSERT INTO engagements(name, created) VALUES ('e', ?)", (db.now(),))
        eng = 1
        set_var(eng, None, "LHOST", "10.8.0.6", "global")
        with db.cursor() as c:
            c.execute("INSERT INTO assets(engagement_id, kind, value, created) VALUES (?, 'domain', 'acme.corp', ?)",
                      (eng, db.now()))
            aid = c.execute("SELECT id FROM assets WHERE value='acme.corp'").fetchone()["id"]
        set_var(eng, aid, "DOMAIN", "acme.corp", "target")
        ctx = context_for(eng, aid)
        self.assertEqual(ctx["DOMAIN"], "acme.corp")
        self.assertEqual(ctx["LHOST"], "10.8.0.6")           # global merged in
        self.assertTrue(ctx["WORK"].endswith("acme.corp"))   # derived from DOMAIN


class TestNmapParser(unittest.TestCase):
    def test_open_ports_only(self):
        facts = nmap_xml.parse(output_path=SAMPLE_XML)
        ports = {f["port"] for f in facts}
        self.assertEqual(ports, {22, 80, 445})               # 443 closed, down-host 8080 skipped
        http = next(f for f in facts if f["port"] == 80)
        self.assertEqual(http["product"], "nginx")


class TestPipelineSuggest(unittest.TestCase):
    def setUp(self):
        reset_db()
        with db.cursor() as c:
            c.execute("INSERT INTO engagements(name, created) VALUES ('e', ?)", (db.now(),))
            c.executemany("INSERT INTO scope(engagement_id, kind, value) VALUES (1,?,?)",
                          [(e["kind"], e["value"]) for e in SCOPE])
            c.execute("INSERT INTO assets(engagement_id, kind, value, created) VALUES (1,'domain','acme.corp',?)",
                      (db.now(),))
            self.aid = c.execute("SELECT id FROM assets").fetchone()["id"]
        self.steps = load_pipeline()

    def ids(self):
        return {s.id for s in suggest(1, self.aid, self.steps)}

    def test_recon_first(self):
        set_var(1, self.aid, "DOMAIN", "acme.corp")
        got = self.ids()
        self.assertIn("subfinder", got)
        self.assertIn("resolve-ip", got)
        self.assertNotIn("nmap-fast", got)          # needs IP, not set yet

    def test_ip_unlocks_scan(self):
        set_var(1, self.aid, "DOMAIN", "acme.corp")
        set_var(1, self.aid, "IP", "203.0.113.10")
        self.assertIn("nmap-fast", self.ids())

    def test_ports_unlock_deep_and_smb(self):
        set_var(1, self.aid, "DOMAIN", "acme.corp")
        set_var(1, self.aid, "IP", "203.0.113.10")
        set_var(1, self.aid, "URL", "http://acme.corp")
        with db.cursor() as c:
            for p, n in [(80, "http"), (445, "smb")]:
                c.execute("INSERT INTO services(engagement_id, asset_id, port, proto, name, created) "
                          "VALUES (1,?,?,'tcp',?,?)", (self.aid, p, n, db.now()))
        got = self.ids()
        self.assertIn("nmap-deep", got)             # port:any satisfied
        self.assertIn("smb-enum", got)              # port:445
        self.assertIn("ffuf-dirs", got)             # var:URL + port:80

    def test_done_step_drops_out(self):
        set_var(1, self.aid, "DOMAIN", "acme.corp")
        self.assertIn("subfinder", self.ids())
        with db.cursor() as c:
            c.execute("INSERT INTO runs(engagement_id, asset_id, step_id, status) VALUES (1,?, 'subfinder','done')",
                      (self.aid,))
        self.assertNotIn("subfinder", self.ids())


class TestExecutorGating(unittest.TestCase):
    def setUp(self):
        reset_db()
        with db.cursor() as c:
            c.execute("INSERT INTO engagements(name, created) VALUES ('e', ?)", (db.now(),))
            c.executemany("INSERT INTO scope(engagement_id, kind, value) VALUES (1,?,?)",
                          [(e["kind"], e["value"]) for e in SCOPE])
            c.execute("INSERT INTO assets(engagement_id, kind, value, created) VALUES (1,'domain','acme.corp',?)",
                      (db.now(),))
            self.aid = c.execute("SELECT id FROM assets").fetchone()["id"]
        set_var(1, self.aid, "DOMAIN", "acme.corp")
        set_var(1, self.aid, "IP", "203.0.113.10")
        set_var(1, self.aid, "URL", "http://acme.corp")
        self.steps = load_pipeline()

    def test_missing_var_not_ok(self):
        # nmap-deep needs $PORTS, which has no services yet
        p = executor.prepare(self.steps["nmap-deep"], 1, self.aid)
        self.assertFalse(p.ok)
        self.assertIn("PORTS", p.missing)

    def test_in_scope_prepared_ok(self):
        p = executor.prepare(self.steps["nmap-fast"], 1, self.aid)
        self.assertTrue(p.ok, p.reason)
        self.assertIn("203.0.113.10", p.cmd)

    def test_exploit_needs_approval(self):
        with db.cursor() as c:
            c.execute("INSERT INTO findings(engagement_id, asset_id, title, location, created) "
                      "VALUES (1,?,'SQL injection','/product?id=',?)", (self.aid, db.now()))
        p = executor.prepare(self.steps["sqlmap-dump"], 1, self.aid)
        self.assertTrue(p.needs_approval)

    def test_out_of_scope_blocked(self):
        from app.pipeline import Step
        evil = Step(id="evil", phase="x", title="x", tier="active", cmd="curl http://evil.com")
        p = executor.prepare(evil, 1, self.aid)
        self.assertFalse(p.ok)
        self.assertIn("evil.com", p.blocked)


class TestStructuredParsers(unittest.TestCase):
    def test_ffuf_promotes_sensitive_paths(self):
        from app.parsers import ffuf_json
        text = ('{"results":[{"url":"http://acme.corp/admin","status":200},'
                '{"url":"http://acme.corp/.git/config","status":200},'
                '{"url":"http://acme.corp/home","status":200}]}')
        facts = ffuf_json.parse(text=text)
        findings = [f for f in facts if f["type"] == "finding"]
        self.assertEqual(len(findings), 2)  # admin + .git, not /home
        git = next(f for f in findings if ".git" in f["location"])
        self.assertEqual(git["severity"], "High")

    def test_nuclei_jsonl(self):
        from app.parsers import nuclei_jsonl
        text = ('{"template-id":"git-config","info":{"name":"Git Exposure","severity":"medium"},"matched-at":"http://acme.corp/.git/config"}\n'
                '{"info":{"name":"XSS","severity":"high"},"host":"acme.corp"}\n')
        facts = nuclei_jsonl.parse(text=text)
        self.assertEqual(len(facts), 2)
        self.assertEqual(facts[0]["severity"], "Medium")
        self.assertEqual(facts[1]["severity"], "High")

    def test_httpx_json_assets(self):
        from app.parsers import httpx_json
        text = ('{"input":"api.acme.corp","status_code":200,"title":"API"}\n'
                '{"input":"dev.acme.corp","status_code":403}\n')
        facts = httpx_json.parse(text=text)
        assets = [f for f in facts if f["type"] == "asset"]
        self.assertEqual({a["value"] for a in assets}, {"api.acme.corp", "dev.acme.corp"})


class TestWebVulnParsers(unittest.TestCase):
    def test_sqlmap_detects_vuln(self):
        from app.parsers import sqlmap_txt
        text = ("sqlmap identified the following injection point(s):\n---\n"
                "Parameter: cat (GET)\n    Type: boolean-based blind\n---\n"
                "back-end DBMS: MySQL")
        facts = sqlmap_txt.parse(text=text, ctx={"PARAMURL": "http://t/l.php?cat=1"})
        self.assertEqual(len(facts), 1)
        self.assertEqual(facts[0]["severity"], "High")
        self.assertIn("cat", facts[0]["location"])

    def test_sqlmap_no_false_positive(self):
        from app.parsers import sqlmap_txt
        self.assertEqual(sqlmap_txt.parse(text="all tested parameters do not appear to be injectable"), [])

    def test_dalfox_array(self):
        from app.parsers import dalfox_json
        text = '[{"type":"V","severity":"high","param":"q","poc":"http://t/?q=<script>"}]'
        facts = dalfox_json.parse(text=text)
        self.assertEqual(len(facts), 1)
        self.assertEqual(facts[0]["severity"], "High")
        self.assertIn("XSS", facts[0]["title"])


# ── Phase 2: unified engine, param fan-out, fact chaining, KB + leads ────────
def _web_engagement():
    """Fresh engagement with an active web target and $DOMAIN/$URL set. Returns eid, aid."""
    reset_db()
    with db.cursor() as c:
        c.execute("INSERT INTO engagements(name, created) VALUES ('e', ?)", (db.now(),))
        c.executemany("INSERT INTO scope(engagement_id, kind, value) VALUES (1,?,?)",
                      [(e["kind"], e["value"]) for e in SCOPE])
        c.execute("INSERT INTO assets(engagement_id, kind, value, active, created) "
                  "VALUES (1,'domain','acme.corp',1,?)", (db.now(),))
        aid = c.execute("SELECT id FROM assets").fetchone()["id"]
    set_var(1, aid, "DOMAIN", "acme.corp")
    set_var(1, aid, "URL", "http://acme.corp")
    return 1, aid


class TestGrammar(unittest.TestCase):
    def test_predicates(self):
        st = {"vars": {"URL", "SQLI_URL"}, "ports": {"80"}, "services": {"http"},
              "artifacts": {"params"}, "findings": ["sql injection /p?id="],
              "finding_classes": {"sqli"}, "obs": {"cve": {"cve-2021-1"}},
              "obs_classes": {"sqli", "xss"}, "tech": {"nginx"}, "versions": {"nginx"},
              "os": {"linux"}, "loot": {"hash"}}
        self.assertTrue(engine.evaluate(["var:URL", "port:80", "service:http"], st))
        self.assertTrue(engine.evaluate(["finding.class:sqli"], st))
        self.assertTrue(engine.evaluate(["obs.class:xss", "tech:nginx", "os:linux"], st))
        self.assertTrue(engine.evaluate([{"any_of": ["var:MISSING", "var:SQLI_URL"]}], st))
        self.assertTrue(engine.evaluate(["not:var:NOPE"], st))
        self.assertTrue(engine.evaluate(["loot:hash", "has:cred"], st))
        self.assertFalse(engine.evaluate(["var:NOPE"], st))
        self.assertFalse(engine.evaluate(["finding.class:xss"], st))

    def test_done_predicate_and_node(self):
        st = {k: set() for k in ("vars", "ports", "services", "artifacts", "finding_classes",
                                 "obs_classes", "tech", "versions", "os", "loot")}
        st["findings"] = []; st["obs"] = {}
        node = {"type": "svc", "data": {"service": "nginx", "host": "h"}}
        self.assertTrue(engine.evaluate(["has:service", "has:host"], st, node=node))
        self.assertTrue(engine.evaluate(["done:x"], st, done={"x"}))
        self.assertFalse(engine.evaluate(["done:x"], st, done=set()))


class TestClassifyParams(unittest.TestCase):
    def test_routing_by_param_name(self):
        urls = ("http://acme.corp/item.php?id=1\n"
                "http://acme.corp/search.php?q=x\n"
                "http://acme.corp/dl.php?file=/etc\n"
                "http://acme.corp/fetch.php?url=http://a")
        facts = web_parsers.classify_params(text=urls, ctx={})
        v = {f["key"]: f["value"] for f in facts if f["type"] == "var"}
        self.assertIn("id=1", v["SQLI_URL"])
        self.assertIn("q=x", v["XSS_URL"])
        self.assertIn("file=", v["LFI_URL"])
        self.assertIn("url=", v["SSRF_URL"])
        classes = {f["class"] for f in facts if f["type"] == "observation"}
        self.assertTrue({"sqli", "xss", "lfi", "ssrf"} <= classes)

    def test_sqli_is_default_when_no_named_param(self):
        facts = web_parsers.classify_params(text="http://acme.corp/p?foo=bar", ctx={})
        v = {f["key"]: f["value"] for f in facts if f["type"] == "var"}
        self.assertIn("foo=bar", v["SQLI_URL"])   # sqlmap is the safe default probe


class TestParamFanout(unittest.TestCase):
    """The params dead-end resolved: after classify, the fan-out is offered."""
    def setUp(self):
        self.eid, self.aid = _web_engagement()
        apply_facts(self.eid, self.aid,
                    [{"type": "artifact", "path": "/w/params.txt", "kind": "params", "lines": 3}])
        self.node = ("file", "params.txt", {"path": "/w/params.txt", "kind": "params"})

    def _acts(self):
        return {a.id for a in node_actions.applicable(self.eid, *self.node)}

    def test_before_classify_is_a_dead_end(self):
        acts = self._acts()
        self.assertEqual(acts, {"param-names", "classify-params"})  # no vuln tests yet

    def test_after_classify_fans_out(self):
        facts = web_parsers.classify_params(
            text="http://acme.corp/p?id=1\nhttp://acme.corp/s?q=x", ctx={})
        apply_facts(self.eid, self.aid, facts)
        acts = self._acts()
        self.assertIn("sqlmap-test", acts)   # SQLI_URL set → node offers it
        self.assertIn("dalfox-scan", acts)   # XSS_URL set
        self.assertNotIn("lfi-test", acts)   # no LFI-class param → precisely omitted
        # …and the same steps surface on the target panel (scope: node+engagement)
        sug = {s.id for s in suggest(self.eid, self.aid)}
        self.assertIn("sqlmap-test", sug)
        self.assertIn("dalfox-scan", sug)


class TestFindingChaining(unittest.TestCase):
    def setUp(self):
        self.eid, self.aid = _web_engagement()
        set_var(self.eid, self.aid, "SQLI_URL", "http://acme.corp/p?id=1")

    def test_sqli_finding_unlocks_dump(self):
        # no finding yet → dump not available
        self.assertNotIn("sqlmap-dump", {s.id for s in suggest(self.eid, self.aid)})
        apply_facts(self.eid, self.aid, [{"type": "finding", "title": "SQL injection",
                    "class": "sqli", "severity": "High", "location": "/p?id="}])
        sug = {s.id for s in suggest(self.eid, self.aid)}
        self.assertIn("sqlmap-dump", sug)     # finding.class:sqli + var:SQLI_URL
        # it is exploit-tier → prepared with needs_approval
        p = executor.prepare(load_pipeline()["sqlmap-dump"], self.eid, self.aid)
        self.assertTrue(p.needs_approval)

    def test_finding_class_via_parser(self):
        facts = __import__("app.parsers.sqlmap_txt", fromlist=["parse"]).parse(
            text="sqlmap identified the following injection point\nParameter: id (GET)",
            ctx={"SQLI_URL": "http://acme.corp/p?id=1"})
        self.assertEqual(facts[0]["class"], "sqli")


class TestUnifiedDoneSet(unittest.TestCase):
    def test_rule_run_drops_step_across_surfaces(self):
        eid, aid = _web_engagement()
        set_var(eid, aid, "SQLI_URL", "http://acme.corp/p?id=1")
        self.assertIn("sqlmap-test", {s.id for s in suggest(eid, aid)})
        # a node run records into the unified rule_runs …
        engine.record_run(eid, "sqlmap-test", "params.txt", "done")
        self.assertIn("sqlmap-test",
                      engine.done_node(eid, "params.txt"))         # node sees it
        # engagement-scoped completion also drops it from the target panel
        engine.record_run(eid, "sqlmap-test", None, "done")
        self.assertNotIn("sqlmap-test", {s.id for s in suggest(eid, aid)})


class TestKBAndLeads(unittest.TestCase):
    def test_searchsploit_kb_rule_needs_version(self):
        eid, aid = _web_engagement()
        # service with no version → KB rule not offered
        with db.cursor() as c:
            c.execute("INSERT INTO services(engagement_id, asset_id, port, proto, name, created) "
                      "VALUES (?,?,80,'tcp','http',?)", (aid, aid, db.now()))
        self.assertNotIn("searchsploit", {s.id for s in suggest(eid, aid)})
        # add product+version → the Exploit-DB lookup becomes relevant
        with db.cursor() as c:
            c.execute("UPDATE services SET product='nginx', version='1.18' WHERE engagement_id=?", (eid,))
        self.assertIn("searchsploit", {s.id for s in suggest(eid, aid)})

    def test_loot_lights_up_crack_lead(self):
        eid, aid = _web_engagement()
        self.assertEqual(leads(eid, aid), [])
        apply_facts(eid, aid, [{"type": "loot", "kind": "hash", "username": "admin",
                                "secret": "5f4dcc3b5aa765d61d8327deb882cf99", "service": "web"}])
        got = {l["id"] for l in leads(eid, aid)}
        self.assertIn("hint-crack-reuse", got)

    def test_default_creds_lead_on_service_node(self):
        eid, aid = _web_engagement()
        got = {l["id"] for l in node_actions.node_leads(
            eid, "svc", "http:80", {"service": "nginx", "host": "acme.corp"})}
        self.assertIn("svc-default-creds", got)


class TestSqlmapLoot(unittest.TestCase):
    def test_dump_rows_become_loot(self):
        dump = ("Database: appdb\nTable: users\n"
                "| id | username | password |\n"
                "| 1 | admin | 5f4dcc3b5aa765d61d8327deb882cf99 |\n")
        facts = web_parsers.sqlmap_loot(text=dump, ctx={"SQLI_URL": "http://acme.corp/p?id=1"})
        loot = [f for f in facts if f["type"] == "loot"]
        self.assertEqual(len(loot), 1)
        self.assertEqual(loot[0]["secret"], "5f4dcc3b5aa765d61d8327deb882cf99")
        self.assertTrue(any(f["type"] == "finding" and f["class"] == "sqli" for f in facts))


if __name__ == "__main__":
    unittest.main(verbosity=2)
