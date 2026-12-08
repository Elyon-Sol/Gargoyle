# SPDX-License-Identifier: Apache-2.0
"""gargoyle-witness/5, first slice: which rule decided a call, whether the
policy's default did, what the policy looked like at start, and which key an
enrolment entry is about. Each is the issuer's statement, from what the
issuer computed; nothing a caller sends sets any of them."""
import json

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gargoyle.approvers import ApproverRegistry
from gargoyle.issuer_service import build_issuer_app, witness_start_fields
from gargoyle.policy import ELIGIBLE, Decision
from gargoyle.rules import RULE_DENIED, RulesPolicy, decide_rules
from gargoyle.witness import WITNESS_VERSION, WitnessLog, verify_witness

from tests.test_oidc_identity import ISS_A, ISS_B, KEYS, events, issuer_key, live, providers, pub_hex
from fastapi.testclient import TestClient

RULES = {"version": "t", "default": "allow", "rules": [
    {"tools": ["delete_file"], "action": "deny", "reason": "NO_DELETES"},
    {"tools": ["write_file"], "args": {"path": "payroll/*"}, "action": "hold"},
    {"tools": ["write_file"], "args": {"path": "notes/*"}, "action": "allow"},
]}


def rules_service(tmp_path, doc=RULES):
    path = tmp_path / "rules.json"
    path.write_text(json.dumps(doc))
    policy = RulesPolicy(str(path))
    witness = WitnessLog(str(tmp_path / "witness.jsonl"), issuer_key, "issuer-1",
                         start_fields=witness_start_fields([ISS_A, ISS_B], None, policy))
    reg = ApproverRegistry(str(tmp_path / "approvers.json"))
    app = build_issuer_app(policy=policy, signing_key=issuer_key, key_id="issuer-1", idp_public_keys=dict(KEYS),
                           providers=providers(), audience="gate", approver_registry=reg, witness=witness)
    return TestClient(app), witness, reg, path


def ask(c, tool, path, **extra):
    return c.post("/issue", json={"target_url": "mcp://fs", "tool": tool, "args": {"path": path, "content": "x"}, **extra},
                  headers=live("s-sam", "sam@alpha.example")).json()


def verified(witness):
    return verify_witness(witness.entries, issuer_public_keys={"issuer-1": issuer_key.public_key()})["accepted"]


# ---- the rules say which rule decided ----------------------------------------

def test_a_decision_names_the_rule_that_made_it_or_the_default():
    d = lambda tool, path: decide_rules(RULES, {"tool": tool, "args": {"path": path}, "principal": "p"})
    assert (d("delete_file", "a").rule, d("delete_file", "a").by_default, d("delete_file", "a").reason) == (0, False, "NO_DELETES")
    assert (d("write_file", "payroll/a").rule, d("write_file", "payroll/a").requires_approval) == (1, True)
    assert (d("write_file", "notes/a").rule, d("write_file", "notes/a").by_default) == (2, False)
    assert (d("write_file", "other/a").rule, d("write_file", "other/a").by_default) == (None, True)
    denied = decide_rules({**RULES, "default": "deny"}, {"tool": "read_file", "args": {}, "principal": "p"})
    assert (denied.reason, denied.rule, denied.by_default) == (RULE_DENIED, None, True)


def test_which_rule_decided_is_not_part_of_what_a_decision_is():
    # The receipt is built from the decision's terms. Two decisions with the same
    # terms are the same decision whichever rule produced them.
    assert decide_rules(RULES, {"tool": "write_file", "args": {"path": "notes/a"}, "principal": "p"}) == Decision(ELIGIBLE)
    assert decide_rules(RULES, {"tool": "write_file", "args": {"path": "other/a"}, "principal": "p"}) == Decision(ELIGIBLE)


# ---- the witness records it ---------------------------------------------------

def test_the_current_witness_version_is_five(tmp_path):
    _, witness, _, _ = rules_service(tmp_path)
    assert WITNESS_VERSION == "gargoyle-witness/5" and witness.entries[0]["witness_version"] == WITNESS_VERSION


def test_an_issued_entry_names_the_rule_and_a_default_allowed_one_says_so(tmp_path):
    c, witness, _, _ = rules_service(tmp_path)
    assert ask(c, "write_file", "notes/a.txt")["issued"] and ask(c, "write_file", "payroll/a.txt")["issued"]
    assert ask(c, "write_file", "elsewhere/a.txt")["issued"]
    by_rule, held, by_default = events(witness, "issued")
    assert by_rule["rule"] == 2 and "by_default" not in by_rule
    assert held["rule"] == 1 and held["held"] is True and "by_default" not in held
    assert by_default["by_default"] is True and "rule" not in by_default
    assert verified(witness)


def test_a_refusal_names_the_rule_that_refused_or_the_default(tmp_path):
    c, witness, _, path = rules_service(tmp_path)
    assert ask(c, "delete_file", "a.txt") == {"issued": False, "reason": "NO_DELETES"}
    path.write_text(json.dumps({**RULES, "default": "deny"}))
    assert ask(c, "read_file", "a.txt") == {"issued": False, "reason": RULE_DENIED}
    by_rule, by_default = events(witness, "refused")
    assert by_rule["rule"] == 0 and "by_default" not in by_rule
    assert by_default["by_default"] is True and "rule" not in by_default
    assert verified(witness)


def test_nothing_the_caller_sends_sets_the_rule_or_the_default_marker(tmp_path):
    c, witness, _, _ = rules_service(tmp_path)
    forged = {"rule": 2, "by_default": False, "claims": {"rule": 2, "by_default": False}}
    assert ask(c, "write_file", "elsewhere/a.txt", **forged)["issued"]
    assert ask(c, "write_file", "payroll/a.txt", rule=2, by_default=True, claims={"by_default": True})["issued"]
    default_allowed, held = events(witness, "issued")
    assert default_allowed["by_default"] is True and "rule" not in default_allowed
    assert held["rule"] == 1 and "by_default" not in held


def test_a_policy_that_is_not_a_rules_file_gets_neither_member(tmp_path):
    from tests.test_oidc_identity import hold, service
    c, witness, _ = service(tmp_path)
    hold(c, live("s-sam", "sam@alpha.example"))
    issued = events(witness, "issued")[0]
    assert "rule" not in issued and "by_default" not in issued
    assert "policy_default" not in events(witness, "started")[0]


def test_a_service_limit_refusal_does_not_claim_a_rule_refused(tmp_path):
    # The rule held the call; the service's own limit refused it. The entry's
    # reason is the limit's, so it carries no `rule`.
    path = tmp_path / "rules.json"
    path.write_text(json.dumps(RULES))
    policy = RulesPolicy(str(path))
    witness = WitnessLog(str(tmp_path / "witness.jsonl"), issuer_key, "issuer-1")
    app = build_issuer_app(policy=policy, signing_key=issuer_key, key_id="issuer-1", idp_public_keys=dict(KEYS),
                           providers=providers(), audience="gate", witness=witness, max_open_holds=1)
    c = TestClient(app)
    assert ask(c, "write_file", "payroll/a.txt")["issued"]
    assert ask(c, "write_file", "payroll/b.txt")["issued"] is False
    refused = events(witness, "refused")[0]
    assert refused["reason"] == "REF_ISSUER_TOO_MANY_HOLDS" and "rule" not in refused and "by_default" not in refused


def test_a_period_decided_by_default_can_be_counted_from_the_witness(tmp_path):
    from gargoyle.witness import decided_counts
    c, witness, _, _ = rules_service(tmp_path)
    ids = [ask(c, "write_file", p)["envelope"]["decision_id"] for p in ("a/1", "a/2", "notes/3")]
    assert decided_counts(witness.entries) == {"by_rule": 1, "by_default": 2, "not_stated": 0}
    assert decided_counts(witness.entries, ids[:1]) == {"by_rule": 0, "by_default": 1, "not_stated": 0}
    older = [{"event": "issued", "decision_id": "x"}, {"event": "issued", "decision_id": "y", "rule": True}, {"event": "refused", "rule": 0}]
    assert decided_counts(older) == {"by_rule": 0, "by_default": 0, "not_stated": 2}


# ---- the posture at start -----------------------------------------------------

def test_the_started_entry_says_what_the_policy_was(tmp_path):
    _, witness, _, _ = rules_service(tmp_path)
    started = events(witness, "started")[0]
    assert started["policy_default"] == "allow"
    assert started["policy_rules"] == {"allow": 1, "hold": 1, "deny": 1}


def test_a_rules_file_that_cannot_be_read_gives_no_posture_and_does_not_stop_the_start(tmp_path):
    bad = tmp_path / "rules.json"
    bad.write_text("{not json")
    fields = witness_start_fields([ISS_A], None, RulesPolicy(str(bad)))
    assert "policy_default" not in fields and "policy_rules" not in fields
    bad.write_text(json.dumps({"version": "t", "default": "sometimes", "rules": []}))
    assert "policy_default" not in witness_start_fields([ISS_A], None, RulesPolicy(str(bad)))
    assert witness_start_fields([ISS_A], None, RulesPolicy(str(tmp_path / "missing.json")))["providers"] == [ISS_A]


def test_a_file_with_no_default_is_reported_as_deny(tmp_path):
    f = tmp_path / "rules.json"
    f.write_text(json.dumps({"version": "t", "rules": []}))
    fields = witness_start_fields([ISS_A], None, RulesPolicy(str(f)))
    assert fields["policy_default"] == "deny" and fields["policy_rules"] == {"allow": 0, "hold": 0, "deny": 0}


# ---- which key an enrolment entry is about ------------------------------------

def test_enrolment_entries_name_the_key(tmp_path):
    c, witness, reg, _ = rules_service(tmp_path)
    dana = live("s-dana", "dana@alpha.example", roles=["Approver"])
    first, second = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    assert c.post("/approvers/enroll", json={"public_key_hex": pub_hex(first)}, headers=dana).json()["enrolled"] is True
    # A second browser's key, with no signature from the first: refused, and the
    # entry names the key that was offered, not the one that stands.
    assert c.post("/approvers/enroll", json={"public_key_hex": pub_hex(second)}, headers=dana).status_code == 409
    assert c.post("/approvers/revoke", json={"upn": "dana@alpha.example"}, headers=dana).json()["revoked"] is True
    # A revoked key offered again is refused, by its own name.
    assert c.post("/approvers/enroll", json={"public_key_hex": pub_hex(first)}, headers=dana).status_code == 409
    assert events(witness, "enrolled")[0]["approver_public_key_hex"] == pub_hex(first)
    refused = events(witness, "enroll_refused")
    assert [r["approver_public_key_hex"] for r in refused] == [pub_hex(second), pub_hex(first)]
    assert events(witness, "revoked")[0]["approver_public_key_hex"] == pub_hex(first)
    assert verified(witness)


def test_an_operators_revoke_on_the_host_is_witnessed_with_the_key(tmp_path):
    c, witness, reg, _ = rules_service(tmp_path)
    dana = live("s-dana", "dana@alpha.example", roles=["Approver"])
    key = Ed25519PrivateKey.generate()
    assert c.post("/approvers/enroll", json={"public_key_hex": pub_hex(key)}, headers=dana).json()["enrolled"] is True
    ApproverRegistry(str(tmp_path / "approvers.json")).revoke("dana@alpha.example", revoked_by="operator")
    c.get("/approvers", headers=dana)                         # the service's next read of the file notices it
    ask(c, "write_file", "notes/a.txt")
    revoked = events(witness, "revoked")
    assert len(revoked) == 1 and revoked[0]["by"] == "operator" and revoked[0]["approver_public_key_hex"] == pub_hex(key)
