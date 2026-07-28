"""
ballot.py — The Belenios ballot object.

A ballot has the CSF'18 shape:
    b = (voter_id, upk_id, (c, sigma), s)

where c is the ElGamal ciphertext, sigma is the well-formedness proof
(elided in this reproduction — see README for the modelling choice),
and s is the voter's signature on the ciphertext bound to upk_id.

The label binding is realised by signing (upk_id || c.a || c.b): this
prevents ciphertext reuse across voters (closing Cortier-Smyth replay)
without pulling in a full NIZK, which is orthogonal to the Section 6
dishonest-registrar attack.
"""

from __future__ import annotations
from dataclasses import dataclass

from .crypto import Params, Ciphertext, encrypt
from .signatures import Signature, sign


@dataclass(frozen=True)
class Ballot:
    voter_id: str
    upk: int             # credential public key the voter believes is theirs
    ciphertext: Ciphertext
    signature: Signature


def _label_message(upk: int, ct: Ciphertext) -> bytes:
    """The bytes signed by the voter: binds ciphertext to credential."""
    def to_bytes(x: int) -> bytes:
        length = max(1, (x.bit_length() + 7) // 8)
        return x.to_bytes(length, "big")
    return to_bytes(upk) + b"|" + to_bytes(ct.a) + b"|" + to_bytes(ct.b)


def build_ballot(params: Params,
                 election_pk: int,
                 voter_id: str,
                 upk: int,
                 usk: int,
                 vote: int) -> Ballot:
    """Voter-side ballot construction.

    The voter believes (upk, usk) is a valid credential pair. In the
    dishonest-registrar attack this belief is wrong: the registrar sends
    a usk' whose upk' is not on the roll. build_ballot itself has no way
    to detect that — the check happens at the ballot box.
    """
    if vote not in (0, 1):
        raise ValueError(f"vote must be 0 or 1 for a yes/no question, got {vote}")

    ct = encrypt(params, election_pk, vote)
    msg = _label_message(upk, ct)
    sig = sign(params, usk, msg)
    return Ballot(voter_id=voter_id, upk=upk, ciphertext=ct, signature=sig)