"""
signatures.py — Schnorr signatures over the ElGamal group.

Same (p, q, g) as crypto.py, so credential keys live in the same subgroup
as encryption keys. This is the scheme modelled in Cortier, Dragan,
Dupressoir, Warinschi, CSF 2018, and its sEUF-CMA property under the
discrete-log assumption is what closes the ballot-stuffing branch of the
verifiability proof.

Interface (matches CSF'18 pseudocode):
    skgen(params)              -> (usk, upk)     # registrar's SKGen
    sign(params, usk, msg)     -> sigma          # voter's Sig
    verify(params, upk, m, s)  -> bool           # ballot box's Verify
"""

from __future__ import annotations
from dataclasses import dataclass
from hashlib import sha256
from secrets import randbelow

from .crypto import Params


# ---------------------------------------------------------------------------
# 1. Signature type
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Signature:
    c: int   # challenge = H(upk, R, message) mod q
    z: int   # response  = k + c * usk mod q


# ---------------------------------------------------------------------------
# 2. Key generation — this is what the registrar runs per voter
# ---------------------------------------------------------------------------

def skgen(params: Params) -> tuple[int, int]:
    """Return (usk, upk) with upk = g^usk mod p, usk uniform in [1, q-1].

    In an honest run, the registrar calls this once per eligible voter,
    sends usk privately to the voter, and publishes upk on the roll.
    A dishonest registrar can run skgen and *not* publish the resulting
    upk — that's the credential-poisoning step of the Section 6 attack.
    """
    usk = 1 + randbelow(params.q - 1)
    upk = pow(params.g, usk, params.p)
    return usk, upk


# ---------------------------------------------------------------------------
# 3. Fiat-Shamir hash — hash inputs to an integer mod q
# ---------------------------------------------------------------------------

def _hash_to_scalar(params: Params, *parts: bytes) -> int:
    """Strong Fiat-Shamir: hash includes the statement (upk, R) and the message.

    Hashing only the commitment R would give weak Fiat-Shamir — the
    Bernhard-Pereira-Warinschi pitfall your Section 4 mentions. Including
    upk and the message binds the signature to a specific signer and payload.
    """
    h = sha256()
    for part in parts:
        h.update(len(part).to_bytes(4, "big"))   # length-prefix to avoid ambiguity
        h.update(part)
    return int.from_bytes(h.digest(), "big") % params.q


def _int_to_bytes(x: int) -> bytes:
    length = max(1, (x.bit_length() + 7) // 8)
    return x.to_bytes(length, "big")


# ---------------------------------------------------------------------------
# 4. Sign and verify
# ---------------------------------------------------------------------------

def sign(params: Params, usk: int, message: bytes) -> Signature:
    """Schnorr signature on `message` under signing key `usk`."""
    upk = pow(params.g, usk, params.p)

    k = 1 + randbelow(params.q - 1)              # fresh nonce
    R = pow(params.g, k, params.p)               # commitment

    c = _hash_to_scalar(params,
                        _int_to_bytes(upk),
                        _int_to_bytes(R),
                        message)
    z = (k + c * usk) % params.q
    return Signature(c=c, z=z)


def verify(params: Params, upk: int, message: bytes, sigma: Signature) -> bool:
    """Return True iff sigma is a valid Schnorr signature on `message` under upk."""
    if not (0 <= sigma.c < params.q and 0 <= sigma.z < params.q):
        return False

    # Reconstruct R' = g^z * upk^(-c) mod p and check H(upk, R', message) == c.
    upk_neg_c = pow(upk, params.q - sigma.c, params.p)   # upk^(-c) = upk^(q-c) mod p
    R_prime = (pow(params.g, sigma.z, params.p) * upk_neg_c) % params.p

    c_check = _hash_to_scalar(params,
                              _int_to_bytes(upk),
                              _int_to_bytes(R_prime),
                              message)
    return c_check == sigma.c


# ---------------------------------------------------------------------------
# 5. Self-test
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    from .crypto import generate_params

    print("Generating parameters...")
    params = generate_params(bits=256)

    usk, upk = skgen(params)
    msg = b"ballot payload: (c, sigma)"

    sig = sign(params, usk, msg)
    assert verify(params, upk, msg, sig), "Honest signature failed to verify"
    print("  honest signature verifies OK")

    # Tampered message should fail
    assert not verify(params, upk, b"tampered payload", sig), \
        "Signature verified on tampered message — this is bad"
    print("  tampered message rejected OK")

    # Different upk should fail (unforgeability sanity check, not a proof)
    _, other_upk = skgen(params)
    assert not verify(params, other_upk, msg, sig), \
        "Signature verified under wrong upk — this is bad"