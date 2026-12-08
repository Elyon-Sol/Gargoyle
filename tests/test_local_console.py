# SPDX-License-Identifier: Apache-2.0
"""The console an approver runs from the package they installed
(docs/design-console-trust.md 4.1, 4.3): served on a loopback address, told
where the issuer is, and able to say which files it is made of."""
import hashlib
import json
import shutil
import subprocess
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from gargoyle.console import (CONSOLE_FILES, console_manifest, console_sha256, issuer_base, make_server)
from gargoyle.envelope import canonical_json

ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / "gargoyle" / "static"
ISSUER = "https://gate.example:8443"


# ---- the hash ------------------------------------------------------------------

def test_the_console_hash_covers_every_file_the_console_is_made_of():
    manifest = console_manifest()
    assert manifest["console_version"] == 1 and set(manifest["files"]) == set(CONSOLE_FILES) == {"approve.html", "approve.js"}
    for name in CONSOLE_FILES:
        assert manifest["files"][name] == hashlib.sha256((STATIC / name).read_bytes()).hexdigest()
    assert console_sha256() == hashlib.sha256(canonical_json(manifest).encode("utf-8")).hexdigest()


def test_a_changed_byte_in_either_file_changes_the_hash(tmp_path):
    for name in CONSOLE_FILES:
        shutil.copy(STATIC / name, tmp_path / name)
    same = console_sha256(tmp_path)
    assert same == console_sha256()
    for name in CONSOLE_FILES:
        original = (tmp_path / name).read_bytes()
        (tmp_path / name).write_bytes(original + b" ")
        assert console_sha256(tmp_path) != same
        (tmp_path / name).write_bytes(original)
    assert console_sha256(tmp_path) == same


# ---- the issuer's address ------------------------------------------------------

def test_the_issuer_address_is_an_origin_over_tls_or_on_loopback():
    assert issuer_base("https://gate.example:8443/") == ISSUER
    assert issuer_base("http://127.0.0.1:8080") == "http://127.0.0.1:8080"
    assert issuer_base("http://localhost:8080") == "http://localhost:8080"
    for bad in ("http://gate.example", "gate.example", "https://gate.example/approve", "https://gate.example/?x=1",
                "https://user@gate.example", "ftp://gate.example", "", "https://"):
        with pytest.raises(ValueError):
            issuer_base(bad)


# ---- the server ----------------------------------------------------------------

@pytest.fixture
def console():
    server = make_server(ISSUER, port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


def get(server, path, host=None):
    port = server.server_address[1]
    req = urllib.request.Request("http://127.0.0.1:%d%s" % (port, path), headers={"Host": host or "127.0.0.1:%d" % port})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, dict((k.lower(), v) for k, v in r.headers.items()), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict((k.lower(), v) for k, v in e.headers.items()), e.read()


def test_it_listens_on_loopback_only(console):
    assert console.server_address[0] == "127.0.0.1"


def test_it_serves_the_packaged_files_byte_for_byte(console):
    status, headers, body = get(console, "/")
    assert status == 200 and body == (STATIC / "approve.html").read_bytes() and headers["content-type"].startswith("text/html")
    status, headers, body = get(console, "/approve.js")
    assert status == 200 and body == (STATIC / "approve.js").read_bytes() and headers["content-type"].startswith("text/javascript")
    assert headers["cache-control"] == "no-store" and headers["x-content-type-options"] == "nosniff"


def test_it_tells_the_page_where_the_issuer_is_and_what_the_console_is(console):
    status, headers, body = get(console, "/console-config.json")
    assert status == 200 and headers["content-type"].startswith("application/json")
    assert json.loads(body) == {"issuer": ISSUER, "console_sha256": console_sha256(), "console_version": 1}


def test_it_serves_nothing_else(console):
    for path in ("/approve", "/approve.html", "/../cli.py", "/static/approve.js", "/console-config.json/x", "/.git/config", "/approve.js/", "/console-config"):
        assert get(console, path)[0] == 404, path


def test_a_request_under_another_host_name_is_refused(console):
    # A page on another site that resolves its own name to 127.0.0.1 must not
    # be served the console under that name.
    port = console.server_address[1]
    assert get(console, "/", host="evil.example:%d" % port)[0] == 403
    assert get(console, "/", host="127.0.0.1:%d" % (port + 1))[0] == 403
    assert get(console, "/", host="localhost:%d" % port)[0] == 200


def test_it_answers_get_only(console):
    port = console.server_address[1]
    req = urllib.request.Request("http://127.0.0.1:%d/" % port, data=b"{}", method="POST")
    with pytest.raises(urllib.error.HTTPError) as e:
        urllib.request.urlopen(req, timeout=5)
    assert e.value.code in (405, 501)


def test_the_command_prints_the_hash_and_refuses_a_bad_issuer(capsys):
    from gargoyle.cli import main
    assert main(["console", "--print-hash"]) == 0
    assert capsys.readouterr().out.strip() == "sha256:" + console_sha256()
    assert main(["console", "--issuer", "http://gate.example"]) == 2
    assert main(["console"]) == 2


# ---- the page's side, under Node -----------------------------------------------

PAGE_SCRIPT = r'''
import { consoleSetup, issuerRequest } from "%s";
const local = await consoleSetup(async (u) => ({ ok: true, json: async () => ({ issuer: "https://gate.example:8443", console_sha256: "%s", console_version: 1 }) }));
const served = await consoleSetup(async (u) => ({ ok: false, status: 404, json: async () => { throw new Error("no"); } }));
const broken = await consoleSetup(async (u) => { throw new Error("offline"); });
const hostile = await consoleSetup(async (u) => ({ ok: true, json: async () => ({ issuer: "javascript:alert(1)", console_sha256: "zz" }) }));
const out = { local, served, broken, hostile,
  grantLocal: issuerRequest(local, "grants", { method: "POST", body: "{}" }, "tok"),
  pendingLocal: issuerRequest(local, "pending", {}, "tok"),
  grantServed: issuerRequest(served, "grants", { method: "POST", body: "{}" }, "tok") };
console.log(JSON.stringify(out));
'''


def test_the_page_addresses_the_issuer_and_reports_its_hash_only_on_a_grant(tmp_path):
    if shutil.which("node") is None:
        pytest.skip("node not installed")
    script = tmp_path / "page.mjs"
    script.write_text(PAGE_SCRIPT % ((STATIC / "approve.js").as_uri(), "ab" * 32))
    out = json.loads(subprocess.run(["node", str(script)], capture_output=True, text=True, check=True).stdout)
    assert out["local"] == {"base": "https://gate.example:8443/", "hash": "ab" * 32}
    # No configuration file: the page was served by the issuer, asks it by relative path and reports no hash.
    assert out["served"] == out["broken"] == {"base": "", "hash": None}
    # A configuration that is not an http(s) origin and a 64-hex hash is not used.
    assert out["hostile"] == {"base": "", "hash": None}
    url, init = out["grantLocal"]
    assert url == "https://gate.example:8443/grants" and init["method"] == "POST" and init["body"] == "{}"
    assert init["headers"] == {"Authorization": "Bearer tok", "content-type": "application/json", "X-Gargoyle-Console": "sha256:" + "ab" * 32}
    url, init = out["pendingLocal"]
    assert url == "https://gate.example:8443/pending" and "X-Gargoyle-Console" not in init["headers"]
    url, init = out["grantServed"]
    assert url == "grants" and "X-Gargoyle-Console" not in init["headers"]


def test_the_page_uses_those_two_functions_for_every_call_to_the_issuer():
    page = (STATIC / "approve.html").read_text(encoding="utf-8")
    assert "consoleSetup" in page and "issuerRequest" in page
    assert 'fetch("approve-config")' not in page and "fetch(path," not in page
