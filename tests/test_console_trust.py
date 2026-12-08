# SPDX-License-Identifier: Apache-2.0
"""Where the signing page came from (docs/design-console-trust.md, 4.2 to 4.5).

The issuer records, on every answer to a posted grant, the origin the browser
named, the hash the console reported and its own reading of that origin. The
audit names a grant signed from the issuer's own page. None of it is proof
of what the approver saw; the tests hold the code to what it can say."""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gargoyle.reconcile import console_findings

from tests.test_oidc_identity import events, grant_for, hold, live, pub_hex, service

LOCAL = "http://127.0.0.1:8445"
HASH = "sha256:" + "ab" * 32
SAM = lambda: live("s-sam", "sam@alpha.example")
DANA = lambda: live("s-dana", "dana@alpha.example", roles=["Approver"])


def enrolled(tmp_path, **kw):
    c, witness, reg = service(tmp_path, **kw)
    key = Ed25519PrivateKey.generate()
    assert c.post("/approvers/enroll", json={"public_key_hex": pub_hex(key)}, headers=DANA()).json()["enrolled"] is True
    return c, witness, key


def release(c, key, **headers):
    env = hold(c, SAM())
    return c.post("/grants", json=grant_for(env, key, "dana@alpha.example"), headers={**DANA(), **headers}).json()


# ---- what the issuer records ---------------------------------------------------

def test_a_grant_posted_from_the_issuers_own_page_is_recorded_as_such(tmp_path):
    c, witness, key = enrolled(tmp_path)
    assert release(c, key, Origin="http://testserver")["accepted"] is True
    g = events(witness, "granted")[0]
    assert g["console_origin"] == "http://testserver" and g["console_origin_class"] == "issuer"
    assert "console_sha256" not in g


def test_a_grant_from_a_listed_console_carries_its_origin_and_the_hash_it_reported(tmp_path):
    c, witness, key = enrolled(tmp_path, console_origins=[LOCAL])
    assert release(c, key, **{"Origin": LOCAL, "X-Gargoyle-Console": HASH})["accepted"] is True
    g = events(witness, "granted")[0]
    assert (g["console_origin"], g["console_origin_class"], g["console_sha256"]) == (LOCAL, "listed", "ab" * 32)


def test_an_origin_that_is_neither_is_other_and_listing_is_exact(tmp_path):
    c, witness, key = enrolled(tmp_path, console_origins=[LOCAL])
    for origin in ("http://127.0.0.1:8446", "http://127.0.0.1:8445.evil.example", "https://127.0.0.1:8445", "null"):
        assert release(c, key, Origin=origin)["accepted"] is True
    assert [g["console_origin_class"] for g in events(witness, "granted")] == ["other"] * 4


def test_a_client_that_sends_no_origin_gets_no_origin_and_no_class(tmp_path):
    c, witness, key = enrolled(tmp_path, console_origins=[LOCAL])
    assert release(c, key, **{"X-Gargoyle-Console": HASH})["accepted"] is True
    g = events(witness, "granted")[0]
    assert "console_origin" not in g and "console_origin_class" not in g and g["console_sha256"] == "ab" * 32


def test_a_reported_hash_that_is_not_a_sha256_is_not_recorded(tmp_path):
    c, witness, key = enrolled(tmp_path)
    for bad in ("ab" * 32, "sha256:xyz", "sha256:" + "AB" * 32 + "00", "md5:" + "ab" * 16, "sha256:" + "ab" * 32 + "\tx"):
        assert release(c, key, **{"Origin": "http://testserver", "X-Gargoyle-Console": bad})["accepted"] is True
    assert all("console_sha256" not in g for g in events(witness, "granted"))


def test_the_grant_body_cannot_set_the_console_members(tmp_path):
    c, witness, key = enrolled(tmp_path, console_origins=[LOCAL])
    env = hold(c, SAM())
    grant = {**grant_for(env, key, "dana@alpha.example"), "console_origin": LOCAL, "console_origin_class": "listed", "console_sha256": "cd" * 32}
    c.post("/grants", json=grant, headers={**DANA(), "Origin": "http://testserver"})
    answers = events(witness, "granted") + events(witness, "grant_refused")
    assert len(answers) == 1 and answers[0]["console_origin_class"] == "issuer" and "console_sha256" not in answers[0]


def test_a_refused_release_records_where_it_came_from_too(tmp_path):
    c, witness, key = enrolled(tmp_path, console_origins=[LOCAL])
    env = hold(c, SAM())
    stranger = Ed25519PrivateKey.generate()
    r = c.post("/grants", json=grant_for(env, stranger, "dana@alpha.example"), headers={**DANA(), "Origin": LOCAL, "X-Gargoyle-Console": HASH})
    assert r.json()["accepted"] is False
    refused = events(witness, "grant_refused")[0]
    assert (refused["console_origin"], refused["console_origin_class"], refused["console_sha256"]) == (LOCAL, "listed", "ab" * 32)


# ---- the cross-origin allowance ------------------------------------------------

def preflight(c, origin):
    return c.options("/grants", headers={"Origin": origin, "Access-Control-Request-Method": "POST",
                                         "Access-Control-Request-Headers": "authorization,content-type,x-gargoyle-console"})


def test_with_no_list_the_service_allows_no_other_origin(tmp_path):
    c, _, _ = enrolled(tmp_path)
    r = preflight(c, LOCAL)
    assert "access-control-allow-origin" not in r.headers


def test_a_listed_origin_passes_preflight_and_an_unlisted_one_does_not(tmp_path):
    c, _, _ = enrolled(tmp_path, console_origins=[LOCAL])
    ok = preflight(c, LOCAL)
    assert ok.status_code == 200 and ok.headers["access-control-allow-origin"] == LOCAL
    assert "x-gargoyle-console" in ok.headers["access-control-allow-headers"].lower()
    assert "access-control-allow-credentials" not in ok.headers       # bearer tokens, never cookies
    assert "access-control-allow-origin" not in preflight(c, "http://127.0.0.1:9999").headers
    got = c.get("/approve-config", headers={"Origin": LOCAL})
    assert got.headers["access-control-allow-origin"] == LOCAL


def test_a_wildcard_or_a_malformed_origin_in_the_list_is_refused_at_start(tmp_path):
    import pytest
    for n, bad in enumerate((["*"], ["http://127.0.0.1:8445/"], ["127.0.0.1:8445"], ["http://127.0.0.1:8445/approve"], [""],
                             ["http://*.example"], [LOCAL, "null"])):
        (tmp_path / str(n)).mkdir()
        with pytest.raises(ValueError):
            service(tmp_path / str(n), console_origins=bad)


def test_behind_a_proxy_the_issuers_public_address_is_still_the_issuers(tmp_path):
    # The service sees http and an inner host; the operator names the address
    # browsers use. An origin that is both the issuer's and listed is the issuer's.
    c, witness, key = enrolled(tmp_path, issuer_origin="https://gate.example", console_origins=["https://gate.example", LOCAL])
    release(c, key, Origin="https://gate.example")
    release(c, key, Origin="http://testserver")
    assert [g["console_origin_class"] for g in events(witness, "granted")] == ["issuer", "issuer"]


# ---- the issuer can stop serving its own console -------------------------------

def test_the_served_console_can_be_turned_off(tmp_path):
    on, _, _ = service(tmp_path)
    assert on.get("/approve").status_code == 200 and on.get("/approve.js").status_code == 200
    (tmp_path / "off").mkdir()
    off, _, _ = service(tmp_path / "off", served_console=False)
    assert off.get("/approve").status_code == 404 and off.get("/approve.js").status_code == 404
    assert off.get("/approve-config").status_code == 200           # a local console still asks how to sign in


# ---- the findings, from the witness alone --------------------------------------

def granted(version=5, **members):
    return {"witness_version": "gargoyle-witness/%d" % version, "seq": 7, "event": "granted", "approval_request_id": "arid-1",
            "approver": "dana@alpha.example", **members}


def names(findings):
    return [f["finding"] for f in findings]


def test_a_grant_signed_from_the_issuers_page_is_a_named_finding_with_no_list_needed():
    f = console_findings([granted(console_origin="https://gate.example", console_origin_class="issuer")])
    assert names(f) == ["GRANT_FROM_SERVED_CONSOLE"] and f[0]["seq"] == 7 and f[0]["approver"] == "dana@alpha.example"
    # A page that reports a known hash from the issuer's origin is still the exposed class.
    f = console_findings([granted(console_origin="https://gate.example", console_origin_class="issuer", console_sha256="ab" * 32)],
                         known_hashes={"ab" * 32})
    assert names(f) == ["GRANT_FROM_SERVED_CONSOLE"]


def test_a_wrong_or_missing_hash_is_a_finding_only_when_a_list_is_supplied():
    listed = granted(console_origin=LOCAL, console_origin_class="listed", console_sha256="cd" * 32)
    bare = granted(console_origin=LOCAL, console_origin_class="listed")
    assert console_findings([listed, bare]) == []
    assert names(console_findings([listed, bare], known_hashes={"ab" * 32})) == ["GRANT_CONSOLE_UNLISTED"] * 2
    assert console_findings([listed], known_hashes={"cd" * 32}) == []


def test_a_version_five_grant_with_no_origin_is_unrecorded_and_an_older_one_is_not_asked():
    assert names(console_findings([granted()])) == ["GRANT_CONSOLE_UNRECORDED"]
    assert console_findings([granted(version=4)]) == []
    assert console_findings([{"event": "issued", "witness_version": "gargoyle-witness/5"}, "junk", granted(version=3)]) == []


def test_only_releases_are_findings_not_refused_ones():
    refused = {**granted(console_origin="https://gate.example", console_origin_class="issuer"), "event": "grant_refused"}
    assert console_findings([refused]) == []


def test_the_audit_fails_on_an_unlisted_hash_and_on_a_served_console_only_when_asked(tmp_path, capsys):
    import pytest
    from gargoyle.cli import _console_report, read_console_hashes
    served = [granted(console_origin="https://gate.example", console_origin_class="issuer")]
    local = [granted(console_origin=LOCAL, console_origin_class="listed", console_sha256="ab" * 32)]
    assert _console_report(served, None, False) == 0 and "GRANT_FROM_SERVED_CONSOLE" in capsys.readouterr().out
    assert _console_report(served, None, True) == 1
    assert _console_report([granted()], None, False) == 0 and _console_report([granted()], None, True) == 1
    assert _console_report(local, {"ab" * 32}, True) == 0
    assert _console_report(local, {"cd" * 32}, False) == 1
    assert _console_report([granted(version=4)], {"cd" * 32}, True) == 0     # an older entry is not asked
    lst = tmp_path / "known.txt"
    lst.write_text("# release 1.0.0\nsha256:%s\n\n%s  # local build\n" % ("AB" * 32, "cd" * 32))
    assert read_console_hashes(str(lst)) == {"ab" * 32, "cd" * 32}
    lst.write_text("ab" * 31 + "\n")
    with pytest.raises(ValueError):
        read_console_hashes(str(lst))


def test_the_live_witness_yields_the_finding_end_to_end(tmp_path):
    c, witness, key = enrolled(tmp_path, console_origins=[LOCAL])
    release(c, key, Origin="http://testserver")
    release(c, key, **{"Origin": LOCAL, "X-Gargoyle-Console": HASH})
    release(c, key)
    assert names(console_findings(witness.entries, known_hashes={"ab" * 32})) == ["GRANT_FROM_SERVED_CONSOLE", "GRANT_CONSOLE_UNRECORDED"]
    assert names(console_findings(witness.entries, known_hashes={"ef" * 32})) == [
        "GRANT_FROM_SERVED_CONSOLE", "GRANT_CONSOLE_UNLISTED", "GRANT_CONSOLE_UNRECORDED"]
