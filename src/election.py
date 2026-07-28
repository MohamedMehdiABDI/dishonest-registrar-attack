"""
election.py — Wire registrar, voters, ballot box, and trustee together.

The dishonest-registrar attack in Cortier et al. (CSF 2018) requires
no special voting-phase behaviour: the registrar's corruption is
entirely in what it publishes on the electoral roll. Voters vote
honestly, the ballot box enforces the three-condition Valid predicate
honestly, and the trustee tallies honestly. The attack works because
the roll itself was manipulated at registration time.
"""

from __future__ import annotations
from dataclasses import dataclass

from .crypto import Params, keygen
from .ballot import build_ballot, Ballot
from .ballot_box import BallotBox
from .trustees import Trustee, TallyResult
from .registrar import Registration


@dataclass(frozen=True)
class ElectionResult:
    accepted: list[Ballot]         # what ended up on the bulletin board
    rejections: dict[str, str]     # voter_id -> reason, for silently rejected ballots
    tally: TallyResult


def run_election(params: Params,
                 registration: Registration,
                 votes: dict[str, int]) -> ElectionResult:
    """Run a full honest election given a Registration and each voter's vote.

    The Registration may itself be dishonest (see DishonestRegistrar in
    registrar.py); the voting and tallying phases here are honest.
    """
    sk, election_pk = keygen(params)
    box = BallotBox(params=params, electoral_roll=set(registration.roll))

    rejections: dict[str, str] = {}
    for voter_id, vote in votes.items():
        usk, upk = registration.credentials[voter_id]
        ballot = build_ballot(params, election_pk, voter_id, upk, usk, vote=vote)
        ok, reason = box.cast(ballot)
        if not ok:
            rejections[voter_id] = reason

    trustee = Trustee(params, sk)
    tally = trustee.tally(box.bulletin_board(), num_voters=len(registration.credentials))

    return ElectionResult(
        accepted=box.bulletin_board(),
        rejections=rejections,
        tally=tally,
    )