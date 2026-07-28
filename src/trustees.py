"""
trustees.py — Tally combination and decryption.

Combines accepted ballots homomorphically and decrypts once. In real
Belenios, decryption is a threshold protocol shared across multiple
trustees; we model a single trustee holding the full sk because the
Section 6 privacy attack does not turn on trustee structure. The
attack works against any correct decryption oracle, threshold or not.
"""

from __future__ import annotations
from dataclasses import dataclass

from .crypto import Params, Ciphertext, decrypt, recover_exponent, homomorphic_add
from .ballot import Ballot


@dataclass(frozen=True)
class TallyResult:
    ciphertext: Ciphertext         # the homomorphic product, before decryption
    tally: int                     # decrypted sum of votes


class Trustee:
    """Single trustee holding the election decryption key sk."""

    def __init__(self, params: Params, sk: int):
        self.params = params
        self.sk = sk

    def tally(self, ballots: list[Ballot], num_voters: int) -> TallyResult:
        """Homomorphically combine ciphertexts, decrypt, recover the exponent.

        num_voters is the maximum possible tally, used to bound the discrete-log
        search in recover_exponent. Passing the roll size is the standard choice.
        """
        if not ballots:
            # Encryption of 0 is (1, 1) up to randomness; a well-formed empty
            # tally would still be a valid ciphertext, but we short-circuit.
            return TallyResult(ciphertext=Ciphertext(a=1, b=1), tally=0)

        combined = ballots[0].ciphertext
        for b in ballots[1:]:
            combined = homomorphic_add(self.params, combined, b.ciphertext)

        g_to_sum = decrypt(self.params, self.sk, combined)
        sum_of_votes = recover_exponent(self.params, g_to_sum, max_m=num_voters)
        return TallyResult(ciphertext=combined, tally=sum_of_votes)