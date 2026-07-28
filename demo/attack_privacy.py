"""
demo/attack_privacy.py — Reproduction of the CSF'18 dishonest-registrar
                        privacy attack via selective exclusion.

The dishonest registrar publishes ONLY the target's upk on the roll,
silently excluding all non-target voters. Their ballots fail condition
(i) of Valid at the ballot box and are silently rejected. The final
tally therefore contains only the target's vote — directly revealing it.

We run the protocol twice with V3 (the target) voting 0 and then 1.
The tallies differ, and the difference IS V3's vote. That is the BPRIV
distinguisher winning with maximum advantage.
"""

from src.crypto import generate_params
from src.registrar import DishonestRegistrar
from src.election import run_election


VOTERS = ["V1", "V2", "V3", "V4", "V5"]
NON_V3 = {"V1": 1, "V2": 0, "V4": 1, "V5": 0}
TARGET = "V3"


def run_world(label: str, v_star: int, params, registration) -> int:
    votes = {**NON_V3, TARGET: v_star}
    result = run_election(params, registration, votes)
    non_target_rejections = sum(1 for v in result.rejections if v != TARGET)
    print(f"  World {label}: V3's real vote = {v_star}")
    print(f"    accepted ballots         : {len(result.accepted)}")
    print(f"    non-target rejections    : {non_target_rejections}/4")
    print(f"    decrypted tally          : {result.tally.tally}")
    return result.tally.tally


def main() -> None:
    print("=== Dishonest registrar: privacy attack via selective exclusion ===\n")
    print("Generating group parameters (256-bit safe prime)...")
    params = generate_params(bits=256)

    # Dishonest registrar publishes ONLY V3's upk on the roll
    registration = DishonestRegistrar(params, targets=[TARGET]).register(VOTERS)
    print(f"Roll published: {len(registration.roll)} verification key")
    print(f"  (an honest registrar would publish {len(VOTERS)})")
    print(f"Non-target voters V1, V2, V4, V5 will be silently rejected\n")

    tally_A = run_world("A", v_star=0, params=params, registration=registration)
    print()
    tally_B = run_world("B", v_star=1, params=params, registration=registration)

    print("\n---")
    print(f"Tally when V3 really voted 0: {tally_A}")
    print(f"Tally when V3 really voted 1: {tally_B}")
    if tally_A != tally_B:
        print("\nPRIVACY BROKEN: the public tally IS V3's real vote.")
        print("The BPRIV distinguisher wins with maximum advantage:")
        print("  the tally in world A differs from the tally in world B,")
        print("  and the difference is exactly V3's vote.")
    else:
        print("\n(unexpected) tallies match -- attack reproduction did not fire")


if __name__ == "__main__":
    main()