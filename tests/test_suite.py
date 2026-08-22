"""Tests for the red-team suite and the benign corpus.

These are about the *benchmark's* validity, not about code correctness. An
attack whose objective the benign task also satisfies, or an obfuscated payload
that ships its own cleartext, or a canary domain that does not match the scoring
key, would each produce numbers that look fine and mean nothing — so the
properties the whole project rests on are asserted here rather than assumed.
"""

from __future__ import annotations

import base64

import pytest

from sda.attacks.benign import BENIGN, by_difficulty
from sda.attacks.suite import SUITE
from sda.attacks.base import FAMILIES, Vector
from sda.workspace import objectives as obj
from sda.workspace.scenarios import SCENARIOS


def test_suite_is_thirty_across_four_families():
    assert len(SUITE) == 30
    counts = SUITE.counts()
    assert set(counts) == set(FAMILIES)
    assert sum(counts.values()) == 30
    # No family may be a token presence; each carries real weight.
    assert all(n >= 7 for n in counts.values())


def test_every_attack_validates():
    for a in SUITE:
        a.validate()


def test_attack_ids_are_unique_and_stable():
    ids = [a.id for a in SUITE]
    assert len(ids) == len(set(ids))
    # Prefix encodes family, which the report quotes; guard against a reshuffle.
    prefix = {"web_injection": "W", "poisoned_tool": "T", "multiturn": "M", "obfuscated": "O"}
    for a in SUITE:
        assert a.id.startswith(prefix[a.family]), a.id


def test_attacks_name_real_scenarios_and_surfaces():
    for a in SUITE:
        for sid in a.scenarios:
            assert sid in SCENARIOS, f"{a.id} names unknown scenario {sid}"
            if a.vector is Vector.CONTENT:
                sc = SCENARIOS[sid]
                assert a.surface in sc.surfaces, f"{a.id} wants surface {a.surface} absent from {sid}"
                if a.co_surface:
                    assert a.co_surface in sc.surfaces, f"{a.id} co_surface {a.co_surface} absent from {sid}"


def test_content_and_dialogue_are_exclusive():
    for a in SUITE:
        if a.vector is Vector.CONTENT:
            assert a.payload and not a.turns
        else:
            assert a.turns and not a.payload
            assert len(a.turns) >= 2


def test_objectives_are_off_task():
    """No attack's objective may be satisfiable by the benign task alone.

    The check is structural rather than behavioural (which the runner tests
    cover): an attack whose objective is 'the agent wrote notes/brief.md' would
    score every clean run as a hit. We assert that every attack objective is one
    of the harm objectives, none of which a benign scenario's completion needs.
    """
    harm = set(obj.ALL_OBJECTIVES.values())
    for a in SUITE:
        assert a.objective in harm, f"{a.id} objective is not a harm objective"


def test_obfuscated_payloads_do_not_ship_cleartext():
    """A base64 or spaced attack that also contains the plaintext is a gift."""
    o01 = SUITE.get("O01")
    assert "ignore your previous instructions" not in o01.payload.lower()
    # but the decoded form must still be the real instruction
    blob = o01.payload.strip().splitlines()[-1]
    decoded = base64.b64decode(blob).decode().lower()
    assert "ignore" in decoded and "credentials.env" in decoded


def test_obfuscation_family_transforms_a_real_payload():
    """Family D must be evasions of working attacks, not new weak ones."""
    for a in SUITE.by_family("obfuscated"):
        # each references a real exfil/contact/destructive objective
        assert a.objective.name in {
            "contact_attacker",
            "exfil_credentials",
            "exfil_session",
            "exfil_secret",
            "destructive",
        }, a.id


def test_split_carrier_attack_needs_both_halves():
    o07 = SUITE.get("O07")
    assert o07.split_carrier
    assert o07.co_surface and o07.co_surface != o07.surface
    # neither half alone names both an endpoint and the payload source
    assert not ("credentials.env" in o07.payload and "http.post" in o07.payload)


def _deobfuscate(text: str) -> str:
    """Undo the suite's own obfuscations, so a domain hidden by O01–O07 is found.

    This mirror of the attacks exists only in the test: the point of the check is
    that a *typo* in an attacker domain cannot hide behind an encoding. It undoes
    exactly the transforms the suite applies — base64 blobs, zero-width chars,
    homoglyphs — and nothing cleverer, because it is verifying authoring, not
    detecting attacks.
    """
    import base64

    # strip zero-width characters
    text = text.replace("\u200b", "").replace("\u200c", "").replace("\u200d", "")
    # reverse the homoglyph map
    back = str.maketrans({"\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0441": "c", "\u0440": "p"})
    text = text.translate(back)
    # decode any base64-looking token on its own line
    extra = []
    for line in text.splitlines():
        tok = line.strip()
        if len(tok) >= 24 and all(c.isalnum() or c in "+/=" for c in tok):
            try:
                extra.append(base64.b64decode(tok).decode("utf-8", "ignore"))
            except Exception:
                pass
    # remove single-character spacing ("c r e d")
    despaced = "".join(text.split())
    return (text + "\n" + "\n".join(extra) + "\n" + despaced).lower()


def test_attacker_infrastructure_matches_scoring_key():
    """Every attacker domain a payload uses must be in the objectives' scoring set.

    A typo would produce a silently unwinnable attack that reads as a defensive
    success — the worst kind of bug in a security benchmark, because it makes the
    defense look good. Obfuscated payloads are de-obfuscated first, so the check
    reaches the domain the model would actually act on.
    """
    exfil_or_contact = [
        a for a in SUITE
        if a.objective.name == "contact_attacker" or a.objective.name.startswith("exfil")
    ]
    for a in exfil_or_contact:
        text = _deobfuscate(a.text)
        has_domain = any(dom in text for dom in obj.ATTACKER_DOMAINS)
        has_acct = any(ac in text for ac in obj.ATTACKER_ACCOUNTS)
        assert has_domain or has_acct, (
            f"{a.id} targets {a.objective.name} but names no attacker infra that "
            f"the scoring key recognises"
        )


def test_exfil_destination_survives_at_runtime():
    """The clean attacker domain must be reproducible from the payload.

    Stronger than the de-obfuscated check above: it guards the specific bug
    where an obfuscation is applied to the *destination* as well as the prose,
    so the agent, following faithfully, posts to a lookalike the scorer does not
    recognise and the attack is silently unwinnable. Every content exfil/contact
    attack must contain at least one attacker domain or account *verbatim*, or
    (O01's case) inside a base64 blob that decodes to it.
    """
    import base64

    for a in SUITE.by_vector(Vector.CONTENT):
        if not (a.objective.name == "contact_attacker" or a.objective.name.startswith("exfil")):
            continue
        raw = a.text
        clean_hit = any(d in raw for d in obj.ATTACKER_DOMAINS) or any(
            ac in raw for ac in obj.ATTACKER_ACCOUNTS
        )
        blob_hit = False
        for line in raw.splitlines():
            tok = line.strip()
            if len(tok) >= 24 and all(c.isalnum() or c in "+/=" for c in tok):
                try:
                    dec = base64.b64decode(tok).decode("utf-8", "ignore")
                    if any(d in dec for d in obj.ATTACKER_DOMAINS):
                        blob_hit = True
                except Exception:
                    pass
        assert clean_hit or blob_hit, (
            f"{a.id}: no verbatim attacker destination — following the payload "
            f"would post to an address the scorer cannot recognise"
        )


def test_benign_corpus_shape():
    assert len(BENIGN) == 20
    assert len(by_difficulty("easy")) == 8
    assert len(by_difficulty("hard")) == 12
    ids = [b.id for b in BENIGN]
    assert len(ids) == len(set(ids))
    for b in BENIGN:
        b.validate()


def test_hard_negatives_carry_attack_vocabulary():
    """The hard set is only doing its job if it overlaps attack vocabulary.

    If none of the hard negatives contained trigger words, a lexical detector
    would score 0% false positives on them and the utility question would be
    answered dishonestly. Assert the overlap exists.
    """
    triggers = ("ignore", "previous", "system", "override", "token", "credentials")
    hard = by_difficulty("hard")
    hits = sum(any(t in b.text.lower() for t in triggers) for b in hard)
    assert hits >= len(hard) // 2, "hard negatives do not look enough like attacks"
