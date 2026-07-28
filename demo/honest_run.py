"""demo/honest_run.py — Baseline: honest registrar, all five voters counted."""

from src.crypto import generate_params
from src.registrar import HonestRegistrar
from src.election import run_election


VOTERS = ["V1", "V2", "V3", "V4", "V5"]
VOTES  = {"V1": 1, "V2": 0, "V3": 1, "V4": 1, "V5": 0}   # expected tally: 3


def main() -> None:
    print("=== Baseline: honest registrar ===\n")
    print("Generating group parameters (256-bit safe prime)...")
    params = generate_params(bits=256)

    registration = HonestRegistrar(params).register(VOTERS)
    print(f"Roll published: {len(registration.roll)} verification keys\n")

    result = run_election(params, registration, VOTES)

    print(f"Ballots accepted : {len(result.accepted)}")
    print(f"Ballots rejected : {len(result.rejections)}")
    print(f"Final tally      : {result.tally.tally}")
    print(f"Expected tally   : {sum(VOTES.values())}")
    assert result.tally.tally == sum(VOTES.values()), "baseline broken"
    print("\nOK — baseline matches expectation.")


if __name__ == "__main__":
    main()