"""Parser registry. A parser turns a tool's raw output (file or text) into a list of
Fact dicts. Facts are tool-agnostic so the rest of the app never touches raw output.

Fact shapes:
  {"type": "service",  "port": 80, "proto": "tcp", "name": "http", "product": "...", "version": "..."}
  {"type": "asset",    "kind": "subdomain", "value": "api.acme.corp", "source": "subfinder"}
  {"type": "artifact", "path": "...", "kind": "subs", "lines": 14}
  {"type": "finding",  "title": "...", "severity": "High", "location": "...", "tool": "..."}
  {"type": "var",      "key": "IP", "value": "203.0.113.10", "scope": "target"}
"""
from . import (nmap_xml, subfinder, dig_a, generic_lines, ffuf_json, nuclei_jsonl,
               httpx_json, sqlmap_txt, dalfox_json, node_extra, searchsploit_json,
               web_parsers)

REGISTRY = {
    "nmap_xml": nmap_xml.parse,
    "subfinder": subfinder.parse,
    "dig_a": dig_a.parse,
    "generic_lines": generic_lines.parse,
    "ffuf_json": ffuf_json.parse,
    "nuclei_jsonl": nuclei_jsonl.parse,
    "httpx_json": httpx_json.parse,
    "sqlmap_txt": sqlmap_txt.parse,
    "dalfox_json": dalfox_json.parse,
    "searchsploit_json": searchsploit_json.parse,
    "node_resolve": node_extra.node_resolve,
    "node_paramsfile": node_extra.node_paramsfile,
    "node_sensitive": node_extra.node_sensitive,
    "node_paramnames": node_extra.node_paramnames,
    # Phase 2 — web fan-out + new facts (classify_params replaces node_set_paramurl)
    "classify_params": web_parsers.classify_params,
    "arjun_params": web_parsers.arjun_params,
    "sqlmap_loot": web_parsers.sqlmap_loot,
    "whatweb_tech": web_parsers.whatweb_tech,
    "dig_dns": web_parsers.dig_dns,
    "gau_urls": web_parsers.gau_urls,
    "lfi_ffuf": web_parsers.lfi_ffuf,
}


def get(name):
    return REGISTRY.get(name)
