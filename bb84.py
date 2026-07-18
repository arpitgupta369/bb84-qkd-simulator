"""
bb84.py -- BB84 Quantum Key Distribution simulator.

Educational implementation of the Bennett-Brassard 1984 (BB84) protocol:
Alice and Bob establish a shared secret key over an (untrusted) quantum
channel plus an authenticated classical channel, and can *detect* an
eavesdropper (Eve) because measuring in the wrong basis unavoidably
disturbs the qubits.

This maps to the *quantum-safe / quantum cryptography* research area.

Randomness
----------
All bit / basis material that ends up in (or influences) the key is drawn
from ``secrets`` (a CSPRNG), never from ``random``.  We wrap the sampling
in small helpers so the intent is explicit.

Qubit model
-----------
A BB84 qubit is one of four states:

    basis 0 (rectilinear +):  bit 0 -> |0>,  bit 1 -> |1>
    basis 1 (diagonal   x):   bit 0 -> |+>,  bit 1 -> |->

Measuring a qubit prepared as ``(prep_basis, bit)`` in ``meas_basis``:
    * if meas_basis == prep_basis  -> deterministic outcome == bit
    * if meas_basis != prep_basis  -> uniformly random outcome (0/1)

This is the exact statistics of an ideal BB84 qubit; we do not need a full
state-vector simulator to reproduce them.

NOT constant-time, NOT side-channel hardened, NOT audited.  Educational only.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

# BB84 security threshold.  For one-way (forward) reconciliation the protocol
# is provably secure only up to a Quantum Bit Error Rate of ~11%.  Above it we
# assume an eavesdropper and abort.
QBER_ABORT_THRESHOLD = 0.11

# Basis labels.
RECTILINEAR = 0  # + basis, states |0>,|1>
DIAGONAL = 1     # x basis, states |+>,|->


# --------------------------------------------------------------------------- #
# CSPRNG helpers
# --------------------------------------------------------------------------- #
def rand_bit() -> int:
    """One cryptographically secure random bit."""
    return secrets.randbits(1)


def rand_bits(n: int) -> List[int]:
    return [secrets.randbits(1) for _ in range(n)]


def rand_event(prob: float, resolution: int = 1_000_000) -> bool:
    """Return True with probability ``prob`` using the CSPRNG."""
    if prob <= 0.0:
        return False
    if prob >= 1.0:
        return True
    return secrets.randbelow(resolution) < int(prob * resolution)


# --------------------------------------------------------------------------- #
# Quantum layer
# --------------------------------------------------------------------------- #
def measure(prep_basis: int, bit: int, meas_basis: int) -> int:
    """Measure a qubit ``(prep_basis, bit)`` in ``meas_basis``."""
    if meas_basis == prep_basis:
        return bit
    return rand_bit()  # incompatible basis -> uniformly random result


# --------------------------------------------------------------------------- #
# Parties
# --------------------------------------------------------------------------- #
@dataclass
class Alice:
    """Sender: chooses random bits and random encoding bases."""
    n: int
    bits: List[int] = field(default_factory=list)
    bases: List[int] = field(default_factory=list)

    def prepare(self) -> None:
        self.bits = rand_bits(self.n)
        self.bases = rand_bits(self.n)

    def qubits(self) -> List[Tuple[int, int]]:
        """The stream of (prep_basis, bit) qubits sent to Bob."""
        return list(zip(self.bases, self.bits))


@dataclass
class Bob:
    """Receiver: chooses random measurement bases."""
    n: int
    bases: List[int] = field(default_factory=list)
    results: List[int] = field(default_factory=list)

    def choose_bases(self) -> None:
        self.bases = rand_bits(self.n)

    def measure_stream(self, incoming: List[Tuple[int, int]]) -> None:
        self.results = [
            measure(prep_basis, bit, self.bases[i])
            for i, (prep_basis, bit) in enumerate(incoming)
        ]


@dataclass
class Eve:
    """
    Intercept-resend eavesdropper.

    For each qubit Eve picks a random basis, measures, and re-prepares a fresh
    qubit encoding her *measured* bit in *her* basis before forwarding it to
    Bob.  When Eve's basis differs from Alice's she collapses the state into
    the wrong basis, which is exactly what leaks her presence.
    """
    n: int
    bases: List[int] = field(default_factory=list)
    results: List[int] = field(default_factory=list)

    def intercept(self, incoming: List[Tuple[int, int]]) -> List[Tuple[int, int]]:
        self.bases = rand_bits(self.n)
        forwarded: List[Tuple[int, int]] = []
        self.results = []
        for i, (prep_basis, bit) in enumerate(incoming):
            e_basis = self.bases[i]
            e_bit = measure(prep_basis, bit, e_basis)
            self.results.append(e_bit)
            # Eve re-encodes her measured bit in her own basis.
            forwarded.append((e_basis, e_bit))
        return forwarded


# --------------------------------------------------------------------------- #
# Channel
# --------------------------------------------------------------------------- #
def apply_channel_noise(stream: List[Tuple[int, int]], noise: float
                        ) -> List[Tuple[int, int]]:
    """
    Simplified symmetric channel noise: with probability ``noise`` a qubit's
    bit value is flipped in transit (a bit-flip error in its own basis).  This
    injects a controllable baseline QBER independent of any eavesdropper.
    """
    if noise <= 0.0:
        return stream
    out = []
    for prep_basis, bit in stream:
        if rand_event(noise):
            bit ^= 1
        out.append((prep_basis, bit))
    return out


# --------------------------------------------------------------------------- #
# Sifting & QBER
# --------------------------------------------------------------------------- #
def sift(alice_bases, bob_bases, alice_bits, bob_results):
    """Keep only positions where Alice's and Bob's bases agree."""
    a_key, b_key, positions = [], [], []
    for i in range(len(alice_bases)):
        if alice_bases[i] == bob_bases[i]:
            a_key.append(alice_bits[i])
            b_key.append(bob_results[i])
            positions.append(i)
    return a_key, b_key, positions


def estimate_qber(a_key, b_key, sample_fraction=0.5):
    """
    Disclose a random sample of the sifted key to estimate the Quantum Bit
    Error Rate, then discard the disclosed positions.

    Returns (qber, remaining_a_key, remaining_b_key).
    """
    n = len(a_key)
    if n == 0:
        return 0.0, [], []
    sample_size = max(1, int(n * sample_fraction))
    # Choose distinct sample indices with the CSPRNG.
    idx = set()
    while len(idx) < sample_size:
        idx.add(secrets.randbelow(n))
    errors = sum(1 for i in idx if a_key[i] != b_key[i])
    qber = errors / sample_size
    keep = [i for i in range(n) if i not in idx]
    return qber, [a_key[i] for i in keep], [b_key[i] for i in keep]


# --------------------------------------------------------------------------- #
# Error reconciliation (Cascade-lite)
# --------------------------------------------------------------------------- #
def _parity(bits) -> int:
    p = 0
    for b in bits:
        p ^= b
    return p


def cascade_reconcile(a_key, b_key, qber_hint=0.03, max_passes=16, seed=None):
    """
    Cascade error reconciliation (with back-propagation).

    Each pass applies a shared random permutation, splits the key into blocks
    (initial size tuned to the QBER via the classic k1 ~= 0.73 / QBER
    heuristic, doubling each pass) and, for every block whose parity differs,
    binary-searches to locate and correct one error in Bob's key.

    The defining "cascade" step is *back-propagation*: correcting a bit flips
    the parity of every earlier-pass block that contained it, exposing a
    previously hidden even-error block, which is then corrected too.  This
    drives the residual error rate to essentially zero.  A confirmation
    exchange (an idealised universal hash over the authenticated channel,
    modelled as an equality check leaking O(1) bits) ends the loop.

    The classical channel is assumed authenticated; every disclosed parity is
    counted so privacy amplification can subtract the leakage.  Returns
    (corrected_b_key, leaked_bits).
    """
    from collections import deque

    b = list(b_key)
    n = len(a_key)
    if n == 0:
        return b, 0
    leaked = 0
    q = qber_hint if qber_hint and qber_hint > 0 else 1.0 / max(2, n)
    block = max(2, min(n, int(round(0.73 / q))))
    rng = _PermRng(seed if seed is not None else secrets.randbits(64))

    pass_blocks = []      # pass_blocks[p]   -> list of blocks (index lists)
    pass_index_map = []   # pass_index_map[p][orig_index] -> block id

    def odd_errors(idx) -> bool:
        pa = pb = 0
        for i in idx:
            pa ^= a_key[i]
            pb ^= b[i]
        return (pa ^ pb) & 1 == 1

    def correct_one(idx) -> int:
        """Binary-search a block known to hold an odd number of errors."""
        nonlocal leaked
        lo, hi = 0, len(idx)
        while hi - lo > 1:
            mid = (lo + hi) // 2
            leaked += 1
            if odd_errors(idx[lo:mid]):
                hi = mid
            else:
                lo = mid
        pos = idx[lo]
        b[pos] ^= 1
        return pos

    for _ in range(max_passes):
        perm = rng.permutation(n)
        blocks = [perm[s:s + block] for s in range(0, n, block)]
        blocks = [bl for bl in blocks if bl]
        imap = {}
        for bid, bl in enumerate(blocks):
            for i in bl:
                imap[i] = bid
        this_pass = len(pass_blocks)
        pass_blocks.append(blocks)
        pass_index_map.append(imap)

        queue = deque()
        for bid, bl in enumerate(blocks):
            leaked += 1  # parity disclosed for this block
            if odd_errors(bl):
                queue.append((this_pass, bid))

        while queue:
            pp, bid = queue.popleft()
            bl = pass_blocks[pp][bid]
            if not odd_errors(bl):
                continue
            pos = correct_one(bl)
            # Back-propagate: the flipped bit changes parity of its block in
            # every pass seen so far -> re-inspect those blocks.
            for qp in range(len(pass_blocks)):
                obid = pass_index_map[qp].get(pos)
                if obid is not None and odd_errors(pass_blocks[qp][obid]):
                    queue.append((qp, obid))

        leaked += 1  # confirmation exchange for this pass
        if b == a_key:
            break
        block = min(n, max(2, block * 2))
    return b, leaked


class _PermRng:
    """Small deterministic PRNG for *public* permutations (SplitMix64)."""
    def __init__(self, seed: int):
        self.state = seed & 0xFFFFFFFFFFFFFFFF

    def _next(self) -> int:
        self.state = (self.state + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
        z = self.state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
        return z ^ (z >> 31)

    def permutation(self, n: int) -> List[int]:
        arr = list(range(n))
        for i in range(n - 1, 0, -1):
            j = self._next() % (i + 1)
            arr[i], arr[j] = arr[j], arr[i]
        return arr


# --------------------------------------------------------------------------- #
# Privacy amplification (Toeplitz universal hashing)
# --------------------------------------------------------------------------- #
def toeplitz_extract(key_bits, out_len, seed_bits=None):
    """
    Privacy amplification via a Toeplitz-matrix universal hash over GF(2).

    A Toeplitz matrix T of shape (out_len x n) is defined by (out_len + n - 1)
    random bits (public seed).  The extracted key is T * key (mod 2).  This is
    a 2-universal hash family; leftover-hash-lemma guarantees the output is
    close to uniform given an upper bound on Eve's knowledge, so we shrink the
    key by (leaked + safety margin) bits and Eve's residual information becomes
    exponentially small.

    Returns (out_bits, seed_bits).
    """
    n = len(key_bits)
    if out_len <= 0 or n == 0:
        return [], seed_bits or []
    need = out_len + n - 1
    if seed_bits is None:
        seed_bits = rand_bits(need)
    # T[i][j] = seed[i - j + (n-1)]  (constant along diagonals)
    out = []
    for i in range(out_len):
        acc = 0
        for j in range(n):
            acc ^= (seed_bits[i - j + (n - 1)] & key_bits[j])
        out.append(acc & 1)
    return out, seed_bits


# --------------------------------------------------------------------------- #
# Full protocol driver
# --------------------------------------------------------------------------- #
@dataclass
class BB84Result:
    n: int
    eve_present: bool
    noise: float
    sifted_len: int
    qber: float
    aborted: bool
    alice_key: List[int]
    bob_key: List[int]
    keys_match: Optional[bool]
    final_key: Optional[List[int]]
    eve_known_bits: Optional[int] = None


def run_bb84(n=2048, eve=False, noise=0.0, sample_fraction=0.5,
             reconcile=True, amplify=True, verbose=False) -> BB84Result:
    """Run one full BB84 session end to end."""
    alice = Alice(n)
    alice.prepare()
    bob = Bob(n)
    bob.choose_bases()

    stream = alice.qubits()

    if eve:
        eve_party = Eve(n)
        stream = eve_party.intercept(stream)

    stream = apply_channel_noise(stream, noise)
    bob.measure_stream(stream)

    a_sift, b_sift, _ = sift(alice.bases, bob.bases, alice.bits, bob.results)
    qber, a_key, b_key = estimate_qber(a_sift, b_sift, sample_fraction)

    aborted = qber > QBER_ABORT_THRESHOLD

    if verbose:
        print(f"  raw qubits sent      : {n}")
        print(f"  sifted key length    : {len(a_sift)}")
        print(f"  estimated QBER       : {qber*100:.2f}%")
        print(f"  abort threshold      : {QBER_ABORT_THRESHOLD*100:.0f}%")

    if aborted:
        return BB84Result(n, eve, noise, len(a_sift), qber, True,
                          a_key, b_key, None, None)

    final_key = None
    leaked = 0
    if reconcile:
        b_key, leaked = cascade_reconcile(a_key, b_key, qber_hint=qber)

    keys_match = (a_key == b_key)

    if amplify and keys_match and len(a_key) > 0:
        # Shrink by leaked reconciliation bits + a security margin.
        margin = max(16, len(a_key) // 8)
        out_len = max(0, len(a_key) - leaked - margin)
        if out_len > 0:
            a_final, seed = toeplitz_extract(a_key, out_len)
            b_final, _ = toeplitz_extract(b_key, out_len, seed)
            final_key = a_final if a_final == b_final else None
    if verbose and keys_match:
        print(f"  reconciled keys match: {keys_match}")
        print(f"  parity bits leaked   : {leaked}")
        if final_key is not None:
            print(f"  final secret key len : {len(final_key)} bits")

    return BB84Result(n, eve, noise, len(a_sift), qber, False,
                      a_key, b_key, keys_match, final_key)
