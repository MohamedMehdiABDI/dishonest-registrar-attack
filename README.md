# Dishonest Registrar Attack, A Belenios Reproduction

A minimal Python reproduction of the dishonest-registrar privacy attack
on the Belenios e-voting protocol:

> V. Cortier, C. C. Drăgan, F. Dupressoir, B. Warinschi,
> *Machine-Checked Proofs for Electronic Voting: Privacy and Verifiability for Belenios*,
> CSF 2018.

The goal is a small, readable code base that lets a reader see, in one
`python -m demo.attack_privacy` command, why Belenios cannot guarantee
ballot privacy against a corrupt credential registrar, even when every
other party (voters, ballot box, trustees) behaves honestly and every
cryptographic primitive is used correctly.




## What the attack demonstrates

The CSF'18 paper argues, informally, that a dishonest registrar can
break ballot privacy by *"selectively preventing some honest ballots
from being counted [...] since only the votes from the targeted voters
would remain"* (Section 3.1). We reproduce that mechanism directly.

The dishonest registrar runs `SKGen` for every voter and distributes
each signing key `usk_id` privately, as an honest registrar would. But
it publishes *only the target voter's* verification key `upk` on the
electoral roll. Non-target voters receive locally valid-looking
credentials and cast their ballots normally; each ballot fails
condition (i) of the `Valid` predicate (`upk` on the roll) and is
silently rejected. Nothing on the bulletin board records that they
tried to vote.

The final tally therefore contains only the target's ciphertext, and
its decryption *is* the target's vote. The demo makes this observable
as a two-world BPRIV distinguisher: run the protocol twice with the
target's real vote set to 0 and then to 1, and the public tallies
differ, the distinguisher wins with maximum advantage.

---

## Requirements

- Python 3.10 or higher
- `pytest` (for the test suite)

No third-party cryptography libraries. All primitives, exponential
ElGamal, Schnorr signatures, Fiat-Shamir, are implemented from scratch, using only Python's `secrets`, `hashlib`, and built-in
`pow`. This is a deliberate choice: black-box libraries would hide the
exact primitives the CSF'18 model reasons about.

---

## Setup

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Running

### The two demos

Baseline, honest registrar, five accepted ballots, tally = sum of votes:

```powershell
python -m demo.honest_run
```

The attack, dishonest registrar, two-world BPRIV comparison:

```powershell
python -m demo.attack_privacy
```

Expected output for the attack demo:

```
Tally when V3 really voted 0: 0
Tally when V3 really voted 1: 1

PRIVACY BROKEN: the public tally IS V3's real vote.
```

### The test suite

```powershell
pytest -v
```

Notable tests:

- `test_ballot_box.py::test_upk_not_on_roll_is_silently_rejected`, the
  ballot box's silent-rejection behaviour, which the attack relies on.
- `test_registrar.py::test_end_to_end_exclusion_attack`, end-to-end,
  proves that non-target ballots are silently rejected and the tally
  contains only the target's vote.

---

## Project structure

```
dishonest-registrar-attack/
├── demo/
│   ├── __init__.py
│   ├── honest_run.py     # baseline
│   └── attack_privacy.py # the BPRIV two-world reproduction
├── src/
│   ├── __init__.py
│   ├── ballot_box.py     # BallotBox with the three-condition Valid predicate
│   ├── ballot.py         # Ballot dataclass and build_ballot
│   ├── crypto.py         # exponential ElGamal: keygen, encrypt, decrypt
│   └── election.py       # run_election orchestrator
│   ├── registrar.py      # HonestRegistrar and DishonestRegistrar
│   ├── signatures.py     # Schnorr signatures with strong Fiat-Shamir
│   ├── trustees.py       # tally combination and decryption
├── tests/
│    ├── __init__.py
│    ├── test_ballot_box.py
│    └── test_registrar.py
├── README.md
└── requirements.txt
```

---

## Mapping the code to the CSF'18 pseudocode

The protocol-level structure follows Figure 9 of [CSF'18]. The
underlying primitives are treated abstractly in the paper via their
security properties; we instantiate them with the standard choices.

| CSF'18                 |  code                                            |
|----------------------------------|------------------------------------------------------|
| `Setup`                          | `crypto.generate_params`, `crypto.keygen`            |
| `Register` / `SKGen`             | `signatures.skgen`, `registrar.HonestRegistrar`      |
| `Vote(id, v, pk, usk)`           | `ballot.build_ballot`                                |
| `Valid(BB, b, pk)` conditions (i)–(iii) | `ballot_box.BallotBox.valid`                  |
| `Tally`                          | `trustees.Trustee.tally`                             |
| Dishonest registrar (Section 3.1)| `registrar.DishonestRegistrar`                       |

In our implementation the entire corruption is at registration time:
the dishonest registrar simply publishes a partial roll. Voters, the
ballot box, and the trustee all behave honestly.

---

## Modelling choices

The reproduction elides parts of Belenios that are not load-bearing for
the privacy attack. All choices are conservative: adding the elided
parts back would not save the protocol against a dishonest registrar.

**Group parameters, 256-bit safe prime.** Deployed Belenios uses
2048-bit or larger. 256 bits keeps parameter generation under 10 seconds
while preserving every algebraic property the attack relies on. The
attack does not turn on the discrete-log hardness margin.

**Signature scheme, Schnorr with strong Fiat-Shamir.** The paper
requires an `sEUF-CMA` signature scheme; Schnorr under discrete-log is
the standard instantiation. The Fiat-Shamir hash input is
`(upk, R, message)`, length-prefixed to avoid ambiguity, this matches
the "strong" transform of Bernhard, Pereira, and Warinschi (ASIACRYPT
2012).

**Label binding, via signed message.** The CSF'18 paper binds the
label `upk` to the ciphertext inside a well-formedness NIZK `σ`. Here
we bind by signing `(upk ‖ c.a ‖ c.b)` directly. This gives the same
guarantee (ciphertexts cannot be lifted to another voter's ballot
without knowing their `usk`) using only primitives we already have.

**Well-formedness NIZK, elided.** The `Valid` predicate's condition
(ii) would check that `σ` proves `c` encrypts a vote in `{0, 1}`. We
skip this check because the dishonest-registrar exclusion attack does
not construct malformed ciphertexts, honest voters build honest
ciphertexts, which are then rejected at condition (i). Adding a full
NIZK would not save the protocol.

**Trustees, single trustee, single decryption key.** Real Belenios
uses a threshold decryption protocol. The attack is against the
decryption *oracle*, not against how the oracle is realised, so a
single trustee is faithful to the CSF'18 model.

**Maximal exclusion.** Our `DishonestRegistrar` publishes only the
target's `upk`, silently excluding every other voter. A real attacker
could exclude fewer voters and still narrow the target's vote
statistically; the maximal case is chosen for a cleanest possible
demonstration.

---

## What this reproduction does *not* claim

- It is not a full formal proof of privacy loss. That is what CSF'18
  provides in EasyCrypt; this code demonstrates the attack concretely
  so a reader can see it fire.
- It is not a critique of deployed Belenios. In practice, the registrar
  is a separately administered party, and the CSF'18 result is best
  read as making an implicit trust assumption explicit.
- It is not a template for building an e-voting system. The parameter
  sizes, the elided NIZK, and the single trustee are all reproduction
  simplifications.

---



reproducing results from Cortier, Drăgan, Dupressoir,
and Warinschi (CSF 2018). All modelling choices and their motivations
are documented above and in the accompanying report.