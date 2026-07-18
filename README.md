# BB84 Quantum Key Distribution Simulator

**A from-scratch simulation of the BB84 protocol that grows a shared secret key over an untrusted quantum channel and *detects* an eavesdropper by the disturbance she leaves behind.**

## Background / why this project

BB84 (Bennett & Brassard, 1984) is the original **quantum key distribution (QKD)** protocol. Its security does not rest on any computational hardness assumption -- it rests on quantum mechanics: an unknown qubit cannot be cloned, and measuring it in the wrong basis irreversibly disturbs it. Two parties, Alice and Bob, can therefore turn that disturbance into a *detectable signal*: an eavesdropper who intercepts the channel inevitably raises the error rate of the shared bits, and above a known threshold they simply abort. This project sits in the **quantum-safe / quantum cryptography** research area and is inspired by the research areas of Prof. Rei Safavi-Naeini's Information Security Lab at the University of Calgary; the code here is my own educational implementation and is not affiliated with or endorsed by her or the lab.

## How it works

A BB84 qubit is one of four states, indexed by a **basis** and a **bit**:

```
basis 0 (rectilinear +):   bit 0 -> |0>     bit 1 -> |1>
basis 1 (diagonal   x):    bit 0 -> |+>     bit 1 -> |->
```

The protocol runs in stages:

1. **Preparation.** Alice draws `n` random bits and `n` random bases (CSPRNG) and encodes each bit in its chosen basis.
2. **Transmission & measurement.** Bob picks his own random basis for each qubit and measures. The measurement statistics are exact: if Bob's basis equals Alice's, he recovers her bit deterministically; if it differs, he gets a uniformly random result.
3. **Sifting.** Over the authenticated classical channel Alice and Bob reveal only their *bases* (never the bits) and keep the positions where the bases matched. On average half the qubits survive.
4. **QBER estimation.** They publicly compare a random sample of the sifted bits to estimate the **Quantum Bit Error Rate**, then discard the disclosed sample. If `QBER > 11%` they abort.
5. **Reconciliation.** A Cascade pass corrects the residual bit errors so both keys are identical.
6. **Privacy amplification.** A Toeplitz universal hash compresses the reconciled key, squeezing out any partial information an eavesdropper (or the channel) may hold.

**Why an eavesdropper is caught.** In the intercept-resend attack Eve measures every qubit in a random basis and forwards a fresh qubit encoding her result. Whenever her basis differs from Alice's (half the time) she re-prepares in the wrong basis; when Bob later measures such a qubit in Alice's basis he gets the wrong bit with probability 1/2. The net induced error on the sifted key is `1/2 x 1/2 = 25%` -- far above the 11% security threshold, so the abort is triggered.

## Features

- Complete BB84 pipeline: preparation, transmission, measurement, sifting, QBER estimation.
- Exact ideal-qubit measurement statistics (no heavyweight state-vector simulator needed).
- Intercept-resend **eavesdropper (Eve)** that empirically drives QBER to ~25%.
- Optional **channel noise** parameter for a realistic non-zero baseline QBER.
- **Cascade error reconciliation** with back-propagation (drives residual errors to zero) and disclosed-parity accounting.
- **Privacy amplification** via a Toeplitz-matrix 2-universal hash (leftover-hash-lemma extractor).
- `--demo` contrasts an honest run (key agreed) with an eavesdropped run (aborted), plus a 30-run QBER average.
- Correctness self-tests covering measurement statistics, sifting, detection, reconciliation and amplification.
- Pure Python standard library; all key material sampled from `secrets` (CSPRNG), never `random`.

## Tech stack

- Python 3.9+ (developed on 3.13)
- Standard library only: `secrets`, `dataclasses`, `statistics`, `argparse`
- No third-party dependencies.

## Installation

```bash
git clone https://github.com/arpitgupta369/bb84-qkd-simulator.git
cd bb84-qkd-simulator
# no dependencies to install -- standard library only
python demo.py --demo
```

## Usage

```bash
python demo.py --demo            # honest vs eavesdropped comparison (default)
python demo.py --eve --bits 4096 # single run with an intercept-resend Eve
python demo.py --noise 0.03      # single run with 3% channel noise
python demo.py --test            # run the correctness self-tests
```

Expected output (`python demo.py --demo`):

```
==============================================================
 BB84 Quantum Key Distribution -- demonstration
==============================================================

[Scenario 1: honest channel, NO Eve]
  raw qubits sent      : 4096
  sifted key length    : 2051
  estimated QBER       : 0.00%
  abort threshold      : 11%
  reconciled keys match: True
  parity bits leaked   : 3
  final secret key len : 895 bits
  >> No eavesdropper detected; sifted keys AGREED.
  >> final key (first 32 bits): 00101101110001000101100111101011...

[Scenario 2: intercept-resend Eve on the line]
  raw qubits sent      : 4096
  sifted key length    : 2032
  estimated QBER       : 23.62%
  abort threshold      : 11%
  >> QBER above threshold -> EAVESDROPPER DETECTED, key discarded.
--------------------------------------------------------------
 Averaging QBER over 30 runs each:
   mean QBER without Eve :  0.00%  (threshold 11%)
   mean QBER with    Eve : 25.47%  (theory ~25%)
--------------------------------------------------------------
```

(Exact numbers vary run to run because bits, bases and the QBER sample are random.)

## Project structure

```
bb84-qkd-simulator/
|-- bb84.py          # core protocol: parties, quantum layer, sifting, QBER,
|                    #   Cascade reconciliation, Toeplitz privacy amplification
|-- demo.py          # CLI driver (--demo / --eve / --noise / --test) + self-tests
|-- test_bb84.py     # test entry point (python test_bb84.py or pytest)
|-- README.md
|-- LICENSE
`-- .gitignore
```

## Security disclaimer

This is an **educational / research implementation** built to illustrate how BB84 works. It simulates ideal qubit statistics on a classical computer -- it is **not** a real quantum device and provides **no** physical-layer security. The code is **not constant-time, not side-channel hardened, and has not been audited**. It must **not** be used to protect real secrets or in production. For real quantum-safe needs use vetted post-quantum libraries (e.g. **liboqs**) and, for classical crypto, audited libraries such as **libsodium** or **PyCryptodome**.

---

Built by **Arpit Gupta** -- [GitHub](https://github.com/arpitgupta369) . [LinkedIn](https://linkedin.com/in/arpit-gupta-060b302a7/)
