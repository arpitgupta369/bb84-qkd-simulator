"""
demo.py -- command-line driver for the BB84 simulator.

    python demo.py --demo            # canonical WITHOUT-Eve vs WITH-Eve run
    python demo.py --eve --bits 4096 # single run with an eavesdropper
    python demo.py --noise 0.03      # single run with 3% channel noise
    python demo.py --test            # run the correctness self-tests
"""

from __future__ import annotations

import argparse
import statistics

from bb84 import run_bb84, QBER_ABORT_THRESHOLD, Alice, Bob, Eve


def _line():
    print("-" * 62)


def scenario(title, **kwargs):
    print(f"\n[{title}]")
    res = run_bb84(verbose=True, **kwargs)
    if res.aborted:
        print("  >> QBER above threshold -> EAVESDROPPER DETECTED, key discarded.")
    else:
        status = "AGREED" if res.keys_match else "MISMATCH"
        print(f"  >> No eavesdropper detected; sifted keys {status}.")
        if res.final_key is not None:
            preview = "".join(str(b) for b in res.final_key[:32])
            print(f"  >> final key (first 32 bits): {preview}...")
    return res


def demo():
    print("=" * 62)
    print(" BB84 Quantum Key Distribution -- demonstration")
    print("=" * 62)

    scenario("Scenario 1: honest channel, NO Eve", n=4096, eve=False, noise=0.0)
    scenario("Scenario 2: intercept-resend Eve on the line", n=4096, eve=True)

    _line()
    print(" Averaging QBER over 30 runs each:")
    clean = [run_bb84(n=1024, eve=False).qber for _ in range(30)]
    tapped = [run_bb84(n=1024, eve=True).qber for _ in range(30)]
    print(f"   mean QBER without Eve : {statistics.mean(clean)*100:5.2f}%  "
          f"(threshold {QBER_ABORT_THRESHOLD*100:.0f}%)")
    print(f"   mean QBER with    Eve : {statistics.mean(tapped)*100:5.2f}%  "
          f"(theory ~25%)")
    _line()
    print(" Takeaway: intercept-resend forces QBER toward 25%, far above the")
    print(" 11% security threshold, so BB84 detects the eavesdropper.")


# --------------------------------------------------------------------------- #
# Correctness self-tests (also importable by test_bb84.py)
# --------------------------------------------------------------------------- #
def test_sifted_keys_match_without_eve():
    """No Eve, no noise -> Alice's and Bob's sifted keys are identical."""
    for _ in range(20):
        res = run_bb84(n=1024, eve=False, noise=0.0, reconcile=False, amplify=False)
        # After sifting (bases match) an honest run has zero errors.
        assert res.qber == 0.0, f"expected 0 QBER, got {res.qber}"
        assert res.alice_key == res.bob_key, "sifted keys diverged without Eve"
        assert not res.aborted
    print("PASS  sifted keys match with no Eve / no noise")


def test_eve_raises_qber():
    """Intercept-resend Eve pushes mean QBER toward 25% and triggers abort."""
    qbers = [run_bb84(n=1500, eve=True).qber for _ in range(40)]
    mean = statistics.mean(qbers)
    assert 0.18 < mean < 0.32, f"Eve QBER out of expected band: {mean}"
    aborts = sum(1 for q in qbers if q > QBER_ABORT_THRESHOLD)
    assert aborts >= 38, f"Eve should almost always be detected, got {aborts}/40"
    print(f"PASS  Eve raises QBER to {mean*100:.1f}% and is detected "
          f"{aborts}/40 runs")


def test_reconciliation_fixes_noise():
    """Cascade reconciliation makes noisy keys agree exactly."""
    fixed = 0
    for _ in range(20):
        res = run_bb84(n=2000, eve=False, noise=0.04,
                       reconcile=True, amplify=False)
        if res.aborted:
            continue
        assert res.keys_match, "reconciliation failed to equalise keys"
        fixed += 1
    assert fixed >= 15, f"too many aborts under mild noise ({fixed}/20 usable)"
    print(f"PASS  Cascade reconciliation corrects noisy keys ({fixed}/20 runs)")


def test_privacy_amplification_agrees():
    """Both parties derive the *same* shorter final key."""
    ok = 0
    for _ in range(20):
        res = run_bb84(n=2000, eve=False, noise=0.02,
                       reconcile=True, amplify=True)
        if res.aborted or not res.keys_match:
            continue
        assert res.final_key is not None
        assert len(res.final_key) < len(res.alice_key)
        ok += 1
    assert ok >= 12, f"privacy amplification produced too few keys ({ok}/20)"
    print(f"PASS  privacy amplification yields matching shorter keys "
          f"({ok}/20 runs)")


def test_measurement_statistics():
    """Same-basis measurement is deterministic; cross-basis is ~50/50."""
    from bb84 import measure
    # same basis -> always returns the bit
    for _ in range(200):
        assert measure(0, 1, 0) == 1
        assert measure(1, 0, 1) == 0
    # cross basis -> roughly uniform
    ones = sum(measure(0, 0, 1) for _ in range(4000))
    assert 1600 < ones < 2400, f"cross-basis not ~50/50: {ones}/4000"
    print("PASS  qubit measurement statistics are correct")


def run_tests():
    print("Running BB84 correctness tests...\n")
    test_measurement_statistics()
    test_sifted_keys_match_without_eve()
    test_eve_raises_qber()
    test_reconciliation_fixes_noise()
    test_privacy_amplification_agrees()
    print("\nAll BB84 tests passed.")


def main():
    ap = argparse.ArgumentParser(description="BB84 QKD simulator")
    ap.add_argument("--demo", action="store_true",
                    help="run the with/without-Eve demonstration")
    ap.add_argument("--test", action="store_true",
                    help="run correctness self-tests")
    ap.add_argument("--eve", action="store_true",
                    help="single run with an intercept-resend eavesdropper")
    ap.add_argument("--noise", type=float, default=0.0,
                    help="channel noise probability (0..1)")
    ap.add_argument("--bits", type=int, default=4096,
                    help="number of qubits Alice sends")
    args = ap.parse_args()

    if args.test:
        run_tests()
    elif args.demo or not (args.eve or args.noise):
        demo()
    else:
        scenario("single run", n=args.bits, eve=args.eve, noise=args.noise)


if __name__ == "__main__":
    main()
