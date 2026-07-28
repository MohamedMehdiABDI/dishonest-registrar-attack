"""Tests for build_ballot + BallotBox, exercising each Valid condition."""

from src.crypto import generate_params, keygen
from src.signatures import skgen, Signature
from src.ballot import build_ballot
from src.ballot_box import BallotBox


def _fresh_election():
    params = generate_params(bits=128)                # small for test speed
    _, election_pk = keygen(params)
    return params, election_pk


def test_honest_ballot_is_accepted():
    params, election_pk = _fresh_election()
    usk, upk = skgen(params)
    box = BallotBox(params=params, electoral_roll={upk})

    ballot = build_ballot(params, election_pk, "V1", upk, usk, vote=1)
    ok, reason = box.cast(ballot)

    assert ok, f"expected accept, got: {reason}"
    assert len(box.bulletin_board()) == 1


def test_upk_not_on_roll_is_silently_rejected():
    """The Section 6 attack: registrar issues usk' whose upk' is not on the roll."""
    params, election_pk = _fresh_election()

    _, upk_honest = skgen(params)                     # what SHOULD be on the roll for V3
    usk_poisoned, upk_poisoned = skgen(params)        # what the registrar actually gives V3

    box = BallotBox(params=params, electoral_roll={upk_honest})
    ballot = build_ballot(params, election_pk, "V3", upk_poisoned, usk_poisoned, vote=1)

    ok, reason = box.cast(ballot)

    assert not ok
    assert "condition (i)" in reason
    assert box.bulletin_board() == []                 # nothing on the board — silent rejection


def test_bad_signature_is_rejected():
    params, election_pk = _fresh_election()
    usk, upk = skgen(params)
    box = BallotBox(params=params, electoral_roll={upk})

    ballot = build_ballot(params, election_pk, "V1", upk, usk, vote=1)
    tampered = ballot.__class__(
        voter_id=ballot.voter_id,
        upk=ballot.upk,
        ciphertext=ballot.ciphertext,
        signature=Signature(c=(ballot.signature.c + 1) % params.q, z=ballot.signature.z),
    )
    ok, reason = box.cast(tampered)

    assert not ok
    assert "condition (iii)" in reason


def test_credential_reuse_is_rejected():
    params, election_pk = _fresh_election()
    usk, upk = skgen(params)
    box = BallotBox(params=params, electoral_roll={upk})

    box.cast(build_ballot(params, election_pk, "V1", upk, usk, vote=1))
    ok, reason = box.cast(build_ballot(params, election_pk, "V1", upk, usk, vote=0))

    assert not ok
    assert "credential-uniqueness" in reason