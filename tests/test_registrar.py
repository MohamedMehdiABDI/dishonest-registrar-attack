"""Tests for the honest and dishonest registrars."""

from src.crypto import generate_params, keygen
from src.ballot import build_ballot
from src.ballot_box import BallotBox
from src.registrar import HonestRegistrar, DishonestRegistrar


VOTERS = ["V1", "V2", "V3", "V4", "V5"]


def _fresh_election():
    params = generate_params(bits=128)
    _, election_pk = keygen(params)
    return params, election_pk


def test_honest_registrar_publishes_every_upk():
    params, _ = _fresh_election()
    reg = HonestRegistrar(params).register(VOTERS)

    assert set(reg.credentials.keys()) == set(VOTERS)
    for vid in VOTERS:
        _, upk = reg.credentials[vid]
        assert upk in reg.roll, f"{vid}'s upk missing from roll"
    assert len(reg.roll) == len(VOTERS)


def test_dishonest_registrar_publishes_only_target_upks():
    """Selective exclusion: only V3's upk is on the roll."""
    params, _ = _fresh_election()
    reg = DishonestRegistrar(params, targets=["V3"]).register(VOTERS)

    # V3's upk IS on the roll
    _, upk_v3 = reg.credentials["V3"]
    assert upk_v3 in reg.roll

    # Every other voter's upk is NOT on the roll
    for vid in VOTERS:
        if vid == "V3":
            continue
        _, upk = reg.credentials[vid]
        assert upk not in reg.roll

    assert len(reg.roll) == 1


def test_end_to_end_exclusion_attack():
    """Full protocol: non-targets are silently rejected, tally IS the target's vote."""
    params, election_pk = _fresh_election()
    reg = DishonestRegistrar(params, targets=["V3"]).register(VOTERS)
    box = BallotBox(params=params, electoral_roll=reg.roll)

    votes = {"V1": 1, "V2": 0, "V3": 1, "V4": 1, "V5": 0}
    outcomes = {}
    for vid in VOTERS:
        usk, upk = reg.credentials[vid]
        ballot = build_ballot(params, election_pk, vid, upk, usk, vote=votes[vid])
        ok, _ = box.cast(ballot)
        outcomes[vid] = ok

    assert outcomes == {"V1": False, "V2": False, "V3": True, "V4": False, "V5": False}
    assert len(box.bulletin_board()) == 1