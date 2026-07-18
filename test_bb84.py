"""
test_bb84.py -- correctness tests for the BB84 simulator.

Run directly:      python test_bb84.py
Or via the demo:   python demo.py --test
Or with pytest:    pytest test_bb84.py
"""

from demo import (
    test_measurement_statistics,
    test_sifted_keys_match_without_eve,
    test_eve_raises_qber,
    test_reconciliation_fixes_noise,
    test_privacy_amplification_agrees,
    run_tests,
)

if __name__ == "__main__":
    run_tests()
