"""Phase A: zero-knowledge proofs for client updates.

Group: the prime-order subgroup of Ed25519 (through libsodium / PyNaCl).
Each quantized update value v_i is hidden in a Pedersen commitment C_i = v_i*G + r_i*H.
The client proves, without opening any commitment:
  1. L-infinity bound: every v_i lies in [-2^(b-1), 2^(b-1))   (bit-decomposition OR proofs)
  2. L2 bound:         sum(v_i^2) <= T^2                       (square proofs + one range proof)
Proofs are non-interactive (Fiat-Shamir with SHA-512).
This is an educational implementation, not audited, and not constant-time.
"""
import hashlib
import secrets

from nacl import bindings as sodium

L = 2**252 + 27742317777372353535851937790883648493  # group order
ID = b"\x01" + b"\x00" * 31                          # identity point
BYTES = 32


def rand():
    return secrets.randbelow(L)


def _enc(s):
    return (s % L).to_bytes(BYTES, "little")


def base(s):
    """s*G"""
    return ID if s % L == 0 else sodium.crypto_scalarmult_ed25519_base_noclamp(_enc(s))


def mul(s, p):
    """s*P"""
    if s % L == 0 or p == ID:
        return ID
    return sodium.crypto_scalarmult_ed25519_noclamp(_enc(s), p)


def add(p, q):
    return sodium.crypto_core_ed25519_add(p, q)


def sub(p, q):
    return sodium.crypto_core_ed25519_sub(p, q)


def valid_point(p):
    return isinstance(p, bytes) and len(p) == BYTES and (
        p == ID or sodium.crypto_core_ed25519_is_valid_point(p))


def _second_generator():
    """H is hashed to the curve, so nobody knows log_G(H)."""
    counter = 0
    while True:
        h = hashlib.sha256(b"fl-zkp-generator-H" + counter.to_bytes(4, "little")).digest()
        if sodium.crypto_core_ed25519_is_valid_point(h):
            return h
        counter += 1


H = _second_generator()


def commit(value, blind):
    return add(base(value), mul(blind, H))


def challenge(*parts):
    h = hashlib.sha512()
    for part in parts:
        h.update(len(part).to_bytes(8, "little") + part)
    return int.from_bytes(h.digest(), "little") % L


# ---------- OR proof: C commits to 0 or 1 ----------
def prove_bit(c_point, bit, r, ctx):
    x = [c_point, sub(c_point, base(1))]        # x[bit] == r*H
    other = 1 - bit
    k, c_other, s_other = rand(), rand(), rand()
    R = [None, None]
    R[bit] = mul(k, H)
    R[other] = sub(mul(s_other, H), mul(c_other, x[other]))   # simulated branch
    c = challenge(ctx, c_point, R[0], R[1])
    cs, ss = [0, 0], [0, 0]
    cs[other], ss[other] = c_other, s_other
    cs[bit] = (c - c_other) % L
    ss[bit] = (k + cs[bit] * r) % L
    return (R[0], R[1], cs[0], ss[0], ss[1])


def verify_bit(c_point, proof, ctx):
    R0, R1, c0, s0, s1 = proof
    if not (valid_point(R0) and valid_point(R1)):
        return False
    c1 = (challenge(ctx, c_point, R0, R1) - c0) % L
    return (mul(s0, H) == add(R0, mul(c0, c_point))
            and mul(s1, H) == add(R1, mul(c1, sub(c_point, base(1)))))


# ---------- Range proof: C commits to u in [0, 2^n) ----------
def prove_range(u, r, n, ctx):
    bits = [(u >> j) & 1 for j in range(n)]       # a value out of range loses its top bits
    blinds = [0] + [rand() for _ in range(n - 1)]
    blinds[0] = (r - sum(b << j for j, b in enumerate(blinds))) % L
    points = [commit(bit, rb) for bit, rb in zip(bits, blinds)]
    proofs = [prove_bit(p, bit, rb, ctx + j.to_bytes(2, "little"))
              for j, (p, bit, rb) in enumerate(zip(points, bits, blinds))]
    return points, proofs


def verify_range(c_point, proof, n, ctx):
    points, proofs = proof
    if len(points) != n or len(proofs) != n or not all(map(valid_point, points)):
        return False
    total = points[-1]                            # Horner: sum of 2^j * C_j
    for p in reversed(points[:-1]):
        total = add(add(total, total), p)
    if total != c_point:
        return False
    return all(verify_bit(p, pr, ctx + j.to_bytes(2, "little"))
               for j, (p, pr) in enumerate(zip(points, proofs)))


# ---------- Square proof: C_s commits to the square of the value in C ----------
def prove_square(c_point, cs_point, v, r, r2, ctx):
    k1, k2, k3 = rand(), rand(), rand()
    R1 = commit(k1, k2)
    R2 = add(mul(k1, c_point), mul(k3, H))
    c = challenge(ctx, c_point, cs_point, R1, R2)
    return (R1, R2, (k1 + c * v) % L, (k2 + c * r) % L, (k3 + c * r2) % L)


def verify_square(c_point, cs_point, proof, ctx):
    R1, R2, z1, z2, z3 = proof
    if not (valid_point(R1) and valid_point(R2)):
        return False
    c = challenge(ctx, c_point, cs_point, R1, R2)
    return (commit(z1, z2) == add(R1, mul(c, c_point))
            and add(mul(z1, c_point), mul(z3, H)) == add(R2, mul(c, cs_point)))


# ---------- Whole update ----------
class Bounds:
    """Public parameters. delta = quantization step, clip = L2 bound, bits = per-value width."""

    def __init__(self, delta=0.01, clip=5.0, bits=8):
        self.delta, self.clip, self.bits = delta, clip, bits
        self.half = 1 << (bits - 1)
        self.t2 = int(clip / delta) ** 2
        self.slack_bits = self.t2.bit_length()

    def encode(self):
        return f"{self.delta}|{self.clip}|{self.bits}".encode()


def _context(header, bounds, commitments):
    return hashlib.sha256(header + bounds.encode() + b"".join(commitments)).digest()


def prove_update(values, header, bounds):
    """values: list of ints. header: binds the proof to a round and a client.

    Returns (proof, blinds). A witness that breaks a bound still yields a proof
    object, but it will not verify (this is how forged updates are tested).
    """
    values = [int(v) for v in values]
    blinds = [rand() for _ in values]
    C = [commit(v, r) for v, r in zip(values, blinds)]
    ctx = _context(header, bounds, C)

    ranges, squares, sq_points = [], [], []
    sum_sq, sum_blind = 0, 0
    for i, (v, r, c) in enumerate(zip(values, blinds, C)):
        tag = ctx + i.to_bytes(4, "little")
        ranges.append(prove_range(v + bounds.half, r, bounds.bits, tag + b"range"))
        r2 = rand()
        cs = add(mul(v, c), mul(r2, H))           # commits v^2 with blind v*r + r2
        sq_points.append(cs)
        squares.append(prove_square(c, cs, v, r, r2, tag + b"square"))
        sum_sq += v * v
        sum_blind += v * r + r2

    slack = (bounds.t2 - sum_sq) % L
    slack_proof = prove_range(slack, -sum_blind % L, bounds.slack_bits, ctx + b"slack")
    return {"C": C, "range": ranges, "sq": sq_points, "square": squares,
            "slack": slack_proof}, blinds


def verify_update(proof, header, bounds, dim):
    """Returns (ok, reason)."""
    try:
        C, sq = proof["C"], proof["sq"]
        if not (len(C) == len(sq) == len(proof["range"]) == len(proof["square"]) == dim):
            return False, "wrong length"
        if not all(map(valid_point, C + sq)):
            return False, "invalid point"
        ctx = _context(header, bounds, C)
        shift = base(bounds.half)
        total = ID
        for i in range(dim):
            tag = ctx + i.to_bytes(4, "little")
            if not verify_range(add(C[i], shift), proof["range"][i], bounds.bits, tag + b"range"):
                return False, f"range proof failed at value {i}"
            if not verify_square(C[i], sq[i], proof["square"][i], tag + b"square"):
                return False, f"square proof failed at value {i}"
            total = add(total, sq[i])
        slack_point = sub(base(bounds.t2), total)
        if not verify_range(slack_point, proof["slack"], bounds.slack_bits, ctx + b"slack"):
            return False, "L2 norm bound proof failed"
        return True, "ok"
    except Exception as exc:   # malformed input must be rejected, never crash the server
        return False, f"malformed proof ({type(exc).__name__})"


def proof_bytes(proof):
    """Serialized size: every point and scalar is 32 bytes."""
    def count(obj):
        if isinstance(obj, (list, tuple)):
            return sum(count(o) for o in obj)
        if isinstance(obj, dict):
            return sum(count(o) for o in obj.values())
        return BYTES
    return count(proof)
