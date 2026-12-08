# SPDX-License-Identifier: Apache-2.0
"""Conformance vectors for the witness (SPEC section 15.1), versions 4 and 5.

tests/fixtures/witness_vectors.json holds one chain: entries of
gargoyle-witness/4 followed by entries of gargoyle-witness/5 that carry
every member version 5 adds. Each entry is recomputed here twice: once
from the specification's words alone (canonical JSON, the hash region,
the signature region), and once by the reference WitnessLog under a
fixed clock. Both must equal the file byte for byte."""
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import gargoyle.witness as wmod
from gargoyle.envelope import canonical_json
from gargoyle.reconcile import console_findings
from gargoyle.witness import WitnessLog, decided_counts, verify_witness

FIXTURE = Path(__file__).parent / "fixtures" / "witness_vectors.json"
SEED_LABEL = "gargoyle witness vector issuer"
KEY_ID = "issuer-vector-1"
T0 = datetime(2026, 12, 8, 12, 0, 0, tzinfo=timezone.utc)
PIN = {"policy_id": "gargoyle.rules/1", "policy_sha256": "11" * 32}
APPROVER_KEY = "22" * 32
OTHER_KEY = "33" * 32
CONSOLE = "44" * 32
LOCAL = "http://127.0.0.1:8445"
ISSUER_ORIGIN = "https://gate.example"

# (version, event, members). The order is the chain's order; `at` advances one second an entry.
STEPS = [
    (4, "started", {"resumed": False, "providers": ["https://id.example"], "software_version": "vector"}),
    (4, "issued", {"principal": "sam@example.com", "tool": "write_file", "held": True, "policy": PIN, "target_url": "mcp://fs",
                   "covered": False, "state_bound": True, "decision_id": "d-0001", "decision_sha256": "aa" * 32,
                   "approval_request_id": "a-0001", "args_sha256": "bb" * 32}),
    (4, "granted", {"approval_request_id": "a-0001", "approver": "dana@example.com", "meaning": "approval",
                    "collected": 1, "required": 1, "hold_kind": "receipt"}),
    (5, "started", {"resumed": True, "providers": ["https://id.example"], "software_version": "vector",
                    "policy_default": "allow", "policy_rules": {"allow": 1, "deny": 1, "hold": 1}}),
    (5, "enrolled", {"approver": "dana@example.com", "approver_id": {"iss": "https://id.example", "sub": "s-dana"},
                     "replaced": False, "oid": None, "approver_public_key_hex": APPROVER_KEY}),
    (5, "enroll_refused", {"approver": "dana@example.com", "reason": "REF_ISSUER_KEY_ENROLLED",
                           "approver_id": {"iss": "https://id.example", "sub": "s-dana"}, "oid": None,
                           "approver_public_key_hex": OTHER_KEY}),
    (5, "issued", {"principal": "sam@example.com", "tool": "write_file", "held": True, "rule": 1, "policy": PIN,
                   "target_url": "mcp://fs", "covered": False, "state_bound": True, "decision_id": "d-0002",
                   "decision_sha256": "cc" * 32, "approval_request_id": "a-0002", "args_sha256": "dd" * 32}),
    (5, "issued", {"principal": "sam@example.com", "tool": "read_file", "held": False, "by_default": True, "policy": PIN,
                   "target_url": "mcp://fs", "covered": False, "state_bound": False, "decision_id": "d-0003",
                   "decision_sha256": "ee" * 32, "approval_request_id": None, "args_sha256": "ff" * 32}),
    (5, "refused", {"principal": "sam@example.com", "tool": "delete_file", "reason": "NO_DELETES", "target_url": "mcp://fs",
                    "policy": PIN, "rule": 0}),
    (5, "grant_refused", {"approval_request_id": "a-0002", "reason": "REF_APPROVAL_SIGNATURE_INVALID", "approver": "dana@example.com",
                          "posted_by": "dana@example.com", "console_origin": LOCAL, "console_origin_class": "listed",
                          "console_sha256": CONSOLE}),
    (5, "granted", {"approval_request_id": "a-0002", "approver": "dana@example.com", "meaning": "approval", "collected": 1,
                    "required": 1, "hold_kind": "receipt", "console_origin": LOCAL, "console_origin_class": "listed",
                    "console_sha256": CONSOLE}),
    (5, "granted", {"approval_request_id": "a-0003", "approver": "dana@example.com", "meaning": "approval", "collected": 1,
                    "required": 1, "hold_kind": "receipt", "console_origin": ISSUER_ORIGIN, "console_origin_class": "issuer"}),
    (5, "granted", {"approval_request_id": "a-0004", "approver": "approver-file", "meaning": "approval", "collected": 1,
                    "required": 1, "hold_kind": "receipt"}),
    (5, "granted", {"approval_request_id": "a-0005", "approver": "dana@example.com", "meaning": "approval", "collected": 1,
                    "required": 1, "hold_kind": "receipt", "console_origin": "https://elsewhere.example",
                    "console_origin_class": "other", "console_sha256": "55" * 32}),
    (5, "revoked", {"approver": "dana@example.com", "by": "dana@example.com", "approver_public_key_hex": APPROVER_KEY}),
]


def key():
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(SEED_LABEL.encode()).digest())


def by_the_text():
    """Each entry built from SPEC 15.1's words, with no call into gargoyle.witness."""
    k, prev, out = key(), "0" * 64, []
    for n, (version, event, members) in enumerate(STEPS, 1):
        entry = {"witness_version": "gargoyle-witness/%d" % version, "seq": n, "prev_sha256": prev,
                 "at": (T0 + timedelta(seconds=n)).isoformat(), "event": event, **members}
        entry["entry_sha256"] = hashlib.sha256(canonical_json(entry).encode("utf-8")).hexdigest()     # everything so far
        entry["issuer_key_id"] = KEY_ID
        entry["issuer_signature"] = k.sign(canonical_json(entry).encode("utf-8")).hex()               # everything but itself
        prev = entry["entry_sha256"]
        out.append(entry)
    return out


def document(entries):
    return {"issuer_seed_label": SEED_LABEL, "issuer_key_id": KEY_ID,
            "issuer_public_key_hex": key().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex(),
            "known_console_hashes": [CONSOLE], "entries": entries, "tail_sha256": entries[-1]["entry_sha256"],
            "console_findings": console_findings(entries, known_hashes=[CONSOLE]),
            "decided": decided_counts(entries)}


VECTORS = json.loads(FIXTURE.read_text(encoding="utf-8"))
TRUST = {KEY_ID: key().public_key()}


def test_the_vectors_recompute_from_the_specification_text():
    assert document(by_the_text()) == VECTORS


def test_the_reference_log_writes_the_same_entries_under_a_fixed_clock(tmp_path, monkeypatch):
    ticks = iter(range(1, len(STEPS) + 1))
    clock = lambda: T0 + timedelta(seconds=next(ticks))
    path = tmp_path / "w.jsonl"
    log = None
    for version, event, members in STEPS:
        monkeypatch.setattr(wmod, "WITNESS_VERSION", "gargoyle-witness/%d" % version)
        if event == "started":
            start = {k: v for k, v in members.items() if k != "resumed"}
            log = WitnessLog(str(path), key(), KEY_ID, start_fields=start, clock=clock)
        else:
            log.record(event, **members)
    written = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert written == VECTORS["entries"]
    assert [canonical_json(e) for e in written] == [canonical_json(e) for e in VECTORS["entries"]]


def test_the_chain_verifies_and_a_version_four_log_still_does():
    whole = verify_witness(VECTORS["entries"], issuer_public_keys=TRUST)
    assert whole["accepted"] and whole["count"] == len(STEPS) and whole["tail_sha256"] == VECTORS["tail_sha256"]
    older = [e for e in VECTORS["entries"] if e["witness_version"] == "gargoyle-witness/4"]
    assert len(older) == 3 and verify_witness(older, issuer_public_keys=TRUST)["accepted"]


def test_every_member_version_five_adds_is_inside_the_hash_and_the_signature():
    added = ("rule", "by_default", "policy_default", "policy_rules", "approver_public_key_hex",
             "console_origin", "console_origin_class", "console_sha256")
    seen = set()
    for i, entry in enumerate(VECTORS["entries"]):
        for member in added:
            if member not in entry:
                continue
            seen.add(member)
            for forged in ({**entry, member: "changed"}, {k: v for k, v in entry.items() if k != member}):
                tampered = VECTORS["entries"][:i] + [forged] + VECTORS["entries"][i + 1:]
                result = verify_witness(tampered, issuer_public_keys=TRUST)
                assert not result["accepted"], (i, member)
    assert seen == set(added)


def test_the_findings_and_the_counts_the_vectors_state():
    assert [(f["finding"], f["seq"]) for f in VECTORS["console_findings"]] == [
        ("GRANT_FROM_SERVED_CONSOLE", 12), ("GRANT_CONSOLE_UNRECORDED", 13), ("GRANT_CONSOLE_UNLISTED", 14)]
    assert VECTORS["decided"] == {"by_rule": 1, "by_default": 1, "not_stated": 1}
