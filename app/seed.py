"""Seed a demo engagement (the 'acme.corp' from the mockup) so the UI and API
have realistic data to render. Idempotent: safe to re-run."""
from .db import connect, init_db, now


def seed():
    init_db()
    with connect() as conn:
        c = conn.cursor()
        c.execute("INSERT OR IGNORE INTO engagements(name, created, work_root) VALUES (?,?,?)",
                  ("acme.corp", now(), "~/engagements/acme.corp"))
        eng = c.execute("SELECT id FROM engagements WHERE name='acme.corp'").fetchone()["id"]

        scope = [("domain", "*.acme.corp"), ("cidr", "203.0.113.0/24"), ("ip", "198.51.100.7")]
        c.executemany("INSERT OR IGNORE INTO scope(engagement_id, kind, value) VALUES (?,?,?)",
                      [(eng, k, v) for k, v in scope])

        assets = [
            ("domain", "acme.corp", "scope", "live", 1),
            ("subdomain", "api.acme.corp", "subfinder", "live", 0),
            ("subdomain", "staging.acme.corp", "crt.sh", "live", 0),
            ("subdomain", "dev.acme.corp", "subfinder", "no-ports", 0),
            ("host", "203.0.113.10", "dig", "live", 0),
            ("host", "198.51.100.7", "scope", "scanning", 0),
            ("subdomain", "vpn.acme.corp", "subfinder", "out-of-scope", 0),
        ]
        c.executemany("INSERT OR IGNORE INTO assets(engagement_id, kind, value, source, status, active, created) "
                      "VALUES (?,?,?,?,?,?,?)", [(eng, *a, now()) for a in assets])
        acme = c.execute("SELECT id FROM assets WHERE engagement_id=? AND value='acme.corp'", (eng,)).fetchone()["id"]

        vars_ = [
            (acme, "target", "DOMAIN", "acme.corp"),
            (acme, "target", "IP", "203.0.113.10"),
            (acme, "target", "URL", "http://acme.corp"),
            (acme, "target", "RPORT", "80"),
            (None, "global", "LHOST", "10.8.0.6"),
            (None, "global", "LPORT", "4444"),
            (None, "global", "WORK", "~/engagements/acme.corp"),
        ]
        for asset_id, scope_, k, v in vars_:
            c.execute("INSERT INTO variables(engagement_id, asset_id, scope, key, value) VALUES (?,?,?,?,?) "
                      "ON CONFLICT(engagement_id, COALESCE(asset_id, -1), key) DO UPDATE SET value=excluded.value",
                      (eng, asset_id, scope_, k, v))

        services = [(80, "http", "nginx", "1.24"), (22, "ssh", "OpenSSH", "8.9p1"), (445, "smb", "Samba", "4.17")]
        c.executemany("INSERT OR IGNORE INTO services(engagement_id, asset_id, port, proto, name, product, version, created) "
                      "VALUES (?,?,?,?,?,?,?,?)", [(eng, acme, p, "tcp", n, pr, ver, now()) for p, n, pr, ver in services])

        findings = [
            ("Exposed .git repository", "Critical", "confirmed", "ffuf", "acme.corp/.git/"),
            ("SMB signing disabled", "High", "open", "nmap", "203.0.113.10:445"),
            ("SQL injection (error-based)", "Medium", "open", "manual", "/product?id="),
        ]
        c.executemany("INSERT OR IGNORE INTO findings(engagement_id, asset_id, title, severity, status, tool, location, created) "
                      "VALUES (?,?,?,?,?,?,?,?)", [(eng, acme, *f, now()) for f in findings])

        artifacts = [("~/engagements/acme.corp/subs.txt", "subs", 14),
                     ("~/engagements/acme.corp/urls-all.txt", "output", 3120)]
        c.executemany("INSERT OR IGNORE INTO artifacts(engagement_id, asset_id, path, kind, lines, created) "
                      "VALUES (?,?,?,?,?,?)", [(eng, acme, *a, now()) for a in artifacts])

        conn.commit()
    print(f"seeded engagement 'acme.corp' (id={eng})")
    return eng


if __name__ == "__main__":
    seed()
