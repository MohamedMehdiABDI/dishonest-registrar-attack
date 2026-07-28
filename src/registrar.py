"""
registrar.py — Honest and dishonest registrars.

The registrar generates a signing keypair per voter, distributes the
signing key privately, and publishes the verification keys on the
electoral roll.

An HONEST registrar publishes every upk.

A DISHONEST registrar publishes ONLY the upks of the "target" voters
whose votes the attacker wants to learn. Non-target voters receive
locally valid credentials, but their upks are not on the roll — so on
voting day their ballots fail condition (i) of Valid and are silently
rejected. The tally then reflects only the target voters, directly
revealing their votes.

This matches the mechanism described (informally) in Cortier, Dragan,
Dupressoir, Warinschi, CSF 2018:

    "a dishonest registrar may selectively prevent some honest ballots
    from being counted which results in a privacy breach, since only
    the votes from the targeted voters would remain."
"""

from __future__ import annotations
from dataclasses import dataclass

from .crypto import Params
from .signatures import skgen


@dataclass(frozen=True)
class Registration:
    """The registrar's output. `credentials[id]` is sent privately to voter `id`;
    `roll` is published on the bulletin board."""
    credentials: dict[str, tuple[int, int]]   # voter_id -> (usk, upk) the voter believes is theirs
    roll: set[int]                             # published upk values


class HonestRegistrar:
    """Runs SKGen per voter and publishes every upk."""

    def __init__(self, params: Params):
        self.params = params

    def register(self, voter_ids: list[str]) -> Registration:
        credentials: dict[str, tuple[int, int]] = {}
        roll: set[int] = set()
        for vid in voter_ids:
            usk, upk = skgen(self.params)
            credentials[vid] = (usk, upk)
            roll.add(upk)
        return Registration(credentials=credentials, roll=roll)


class DishonestRegistrar:
    """Publishes only the target voters' upks on the roll.

    Non-target voters receive a locally valid credential (usk, upk), but
    their upk is silently omitted from the published roll. The voter
    cannot detect this locally: they can compute upk = g^usk, but they
    have no way to check whether the roll contains it.
    """

    def __init__(self, params: Params, targets: list[str]):
        self.params = params
        self.targets = set(targets)

    def register(self, voter_ids: list[str]) -> Registration:
        for target in self.targets:
            if target not in voter_ids:
                raise ValueError(f"target {target!r} is not in the voter list")

        credentials: dict[str, tuple[int, int]] = {}
        roll: set[int] = set()
        for vid in voter_ids:
            usk, upk = skgen(self.params)
            credentials[vid] = (usk, upk)
            if vid in self.targets:
                roll.add(upk)                     # only target upks are published
        return Registration(credentials=credentials, roll=roll)