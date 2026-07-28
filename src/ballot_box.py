"""
ballot_box.py — Ballot box with the three-condition Valid predicate.

The Valid predicate, verbatim from CSF'18 Figure 9 and your Section 3:
    (i)   upk appears on the electoral roll
    (ii)  the well-formedness proof sigma verifies       (elided here)
    (iii) the signature s verifies under upk on the ciphertext

Plus the credential-uniqueness invariant: each upk on the roll can be
used at most once (no revote in this reproduction).

The Section 6 attack turns on condition (i): the registrar hands V3 a
usk' whose upk' is NOT on the roll, so V3's ballot is silently rejected.
Nothing on the bulletin board records that V3 tried to vote.
"""

from __future__ import annotations
from dataclasses import dataclass, field

from .crypto import Params
from .signatures import verify
from .ballot import Ballot, _label_message


@dataclass
class BallotBox:
    params: Params
    electoral_roll: set[int]                   # set of upk values published by the registrar
    accepted: list[Ballot] = field(default_factory=list)
    _used_upks: set[int] = field(default_factory=set)

    def valid(self, ballot: Ballot) -> tuple[bool, str]:
        """Return (accepted?, reason). Reason is a human-readable trace string."""
        # (i) upk on the roll
        if ballot.upk not in self.electoral_roll:
            return False, "condition (i) failed: upk not on electoral roll"

        # credential-uniqueness invariant
        if ballot.upk in self._used_upks:
            return False, "credential-uniqueness invariant failed: upk already used"

        # (ii) well-formedness proof — elided in this reproduction
        # (would be: assert verify_nizk(...))

        # (iii) signature verifies under upk
        msg = _label_message(ballot.upk, ballot.ciphertext)
        if not verify(self.params, ballot.upk, msg, ballot.signature):
            return False, "condition (iii) failed: signature does not verify under upk"

        return True, "accepted"

    def cast(self, ballot: Ballot) -> tuple[bool, str]:
        """Attempt to cast a ballot. Silently rejected ballots leave no trace on the board."""
        ok, reason = self.valid(ballot)
        if ok:
            self.accepted.append(ballot)
            self._used_upks.add(ballot.upk)
        return ok, reason

    def bulletin_board(self) -> list[Ballot]:
        """The public list of accepted ballots. Rejected ballots do not appear."""
        return list(self.accepted)