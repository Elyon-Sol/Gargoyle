# SPDX-License-Identifier: Apache-2.0
"""An auditor writes down a chain's tail hash at one audit and, at the next,
asks whether today's chain still contains it. A chain that verifies and
contains the noted hash extends what was seen; one that does not was
rewritten, truncated or is another file."""
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gargoyle.witness import WitnessLog, chain_extends

key = Ed25519PrivateKey.generate()


def chain(tmp_path, n=5, name="w.jsonl"):
    log = WitnessLog(str(tmp_path / name), key, "issuer-1")
    for i in range(n - 1):
        log.record("issued", principal="p", tool="t", decision_id="d-%d" % i)
    return log.entries


def test_a_tail_noted_earlier_is_found_and_says_how_far_the_chain_has_grown(tmp_path):
    entries = chain(tmp_path)
    noted = entries[2]["entry_sha256"]
    assert chain_extends(entries, noted) == {"extends": True, "seq": 3, "since": 2}
    assert chain_extends(entries, entries[-1]["entry_sha256"]) == {"extends": True, "seq": 5, "since": 0}
    assert chain_extends(entries, noted[:16]) == {"extends": True, "seq": 3, "since": 2}      # the audit prints 16 digits
    assert chain_extends(entries, noted.upper())["extends"] is True


def test_a_chain_that_does_not_hold_the_noted_tail_does_not_extend_it(tmp_path):
    entries = chain(tmp_path)
    other = chain(tmp_path, name="other.jsonl")
    assert chain_extends(other, entries[2]["entry_sha256"]) == {"extends": False, "reason": "PRIOR_TAIL_NOT_FOUND"}
    # Truncated to before the noted entry: the same.
    assert chain_extends(entries[:2], entries[2]["entry_sha256"])["reason"] == "PRIOR_TAIL_NOT_FOUND"


def test_a_file_that_begins_right_after_the_noted_tail_extends_it(tmp_path):
    # A rotated log: its first entry names the noted tail as the entry before it.
    entries = chain(tmp_path)
    assert chain_extends(entries[3:], entries[2]["entry_sha256"]) == {"extends": True, "seq": 3, "since": 2}
    assert chain_extends(entries[4:], entries[2]["entry_sha256"])["extends"] is False


def test_what_is_not_a_hash_or_is_too_short_to_name_one_is_refused(tmp_path):
    entries = chain(tmp_path)
    for bad in ("", "abc", entries[2]["entry_sha256"][:15], "zz" * 32, entries[2]["entry_sha256"] + "00", None, 7):
        with pytest.raises(ValueError):
            chain_extends(entries, bad)


def test_a_prefix_that_names_two_entries_is_not_an_answer():
    twins = [{"seq": 1, "entry_sha256": "ab" * 8 + "11" * 24, "prev_sha256": "0" * 64},
             {"seq": 2, "entry_sha256": "ab" * 8 + "22" * 24, "prev_sha256": "ab" * 8 + "11" * 24}]
    assert chain_extends(twins, "ab" * 8) == {"extends": False, "reason": "PRIOR_TAIL_AMBIGUOUS"}
    assert chain_extends(twins, "ab" * 8 + "11")["extends"] is True


def test_the_audit_reports_it_and_fails_when_the_chain_does_not_extend(tmp_path, capsys):
    from gargoyle.cli import _prior_tail_report
    entries = chain(tmp_path)
    assert _prior_tail_report("witness", entries, entries[1]["entry_sha256"], True) == 0
    assert "witness extends the tail noted earlier (seq 2); 3 entries since" in capsys.readouterr().out
    assert _prior_tail_report("witness", entries, "cd" * 32, True) == 1
    assert "PRIOR_TAIL_NOT_FOUND" in capsys.readouterr().out
    # A chain that did not verify cannot show that it extends anything, even if the hash is in the file.
    assert _prior_tail_report("witness", entries, entries[1]["entry_sha256"], False) == 1
    assert "did not verify" in capsys.readouterr().out
    assert _prior_tail_report("witness", entries, None, True) == 0 and capsys.readouterr().out == ""
    assert _prior_tail_report("witness", entries, "nonsense", True) == 2
