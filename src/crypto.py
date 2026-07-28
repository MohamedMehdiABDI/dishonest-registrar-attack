"""
crypto.py — Exponential ElGamal for the Belenios reproduction.

The vote v is encoded as g^v inside the ciphertext, so multiplying
ciphertexts componentwise adds votes homomorphically. Recovering the
tally means finding v such that g^v equals the decrypted group element
— a discrete log that is trivial for small tallies (v ≤ number of voters).

This maps to the primitives in Cortier, Dragan, Dupressoir, Warinschi,
"Machine-Checked Proofs for Electronic Voting..." (CSF 2018), Section 3.
"""

from __future__ import annotations
from dataclasses import dataclass
from secrets import randbelow
from typing import Optional


# ---------------------------------------------------------------------------
# 1. Group parameters: safe prime p = 2q + 1, generator g of order q
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Params:
    p: int   # safe prime
    q: int   # (p - 1) / 2, prime, order of the subgroup we work in
    g: int   # generator of the order-q subgroup


def _is_probable_prime(n: int, k: int = 40) -> bool:
    """Miller-Rabin primality test."""
    if n < 2:
        return False
    for small in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31):
        if n == small:
            return True
        if n % small == 0:
            return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(k):
        a = 2 + randbelow(n - 3)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_params(bits: int = 256) -> Params:
    """Generate a safe prime p = 2q + 1 and a generator g of the order-q subgroup.

    256 bits is fine for a paper reproduction; deployed Belenios uses 2048+.
    """
    while True:
        q_cand = randbelow(1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if not _is_probable_prime(q_cand):
            continue
        p_cand = 2 * q_cand + 1
        if _is_probable_prime(p_cand):
            p, q = p_cand, q_cand
            break
    # g of order q: pick h in [2, p-2], let g = h^2 mod p. If g != 1, g has order q.
    while True:
        h = 2 + randbelow(p - 3)
        g = pow(h, 2, p)
        if g != 1:
            return Params(p=p, q=q, g=g)


# ---------------------------------------------------------------------------
# 2. Keys and ciphertexts
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Ciphertext:
    a: int   # g^r mod p
    b: int   # pk^r * g^m mod p


def keygen(params: Params) -> tuple[int, int]:
    """Return (sk, pk) with pk = g^sk mod p. sk uniform in [1, q-1]."""
    sk = 1 + randbelow(params.q - 1)
    pk = pow(params.g, sk, params.p)
    return sk, pk


def encrypt(params: Params, pk: int, m: int,
            randomness: Optional[int] = None) -> Ciphertext:
    """Encrypt m as an *exponent*. The ciphertext hides g^m, not m directly."""
    r = randomness if randomness is not None else 1 + randbelow(params.q - 1)
    a = pow(params.g, r, params.p)
    b = (pow(pk, r, params.p) * pow(params.g, m, params.p)) % params.p
    return Ciphertext(a=a, b=b)


def decrypt(params: Params, sk: int, ct: Ciphertext) -> int:
    """Return g^m mod p. Caller recovers m via a small discrete log."""
    a_to_sk = pow(ct.a, sk, params.p)
    a_to_sk_inv = pow(a_to_sk, params.p - 2, params.p)   # Fermat's little theorem
    return (ct.b * a_to_sk_inv) % params.p


def recover_exponent(params: Params, g_to_m: int, max_m: int) -> int:
    """Find m in [0, max_m] with g^m == g_to_m. Linear search — fine for a small tally."""
    acc = 1
    for m in range(max_m + 1):
        if acc == g_to_m:
            return m
        acc = (acc * params.g) % params.p
    raise ValueError(f"Could not recover m in [0, {max_m}]")


def homomorphic_add(params: Params, ct1: Ciphertext, ct2: Ciphertext) -> Ciphertext:
    """Componentwise product: encryption of g^(m1 + m2)."""
    return Ciphertext(
        a=(ct1.a * ct2.a) % params.p,
        b=(ct1.b * ct2.b) % params.p,
    )


# ---------------------------------------------------------------------------
# 3. Self-test — run this file directly to check everything works
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print("Generating 256-bit safe prime parameters (this takes a few seconds)...")
    params = generate_params(bits=256)
    print(f"  p is {params.p.bit_length()} bits")

    sk, pk = keygen(params)
    print("  keys generated")

    votes = [1, 0, 1, 1, 0]           # five voters, three yes, two no
    cts = [encrypt(params, pk, v) for v in votes]
    print(f"  encrypted votes: {votes}")

    tally_ct = cts[0]
    for ct in cts[1:]:
        tally_ct = homomorphic_add(params, tally_ct, ct)

    g_to_tally = decrypt(params, sk, tally_ct)
    tally = recover_exponent(params, g_to_tally, max_m=len(votes))
    print(f"  decrypted tally: {tally}  (expected: {sum(votes)})")

    assert tally == sum(votes), "Tally mismatch — something is broken."
    print("OK — exponential ElGamal is working.")