"""Phase B: 1-out-of-N Oblivious Transfer (Chou-Orlandi style, semi-honest).

  Sender:   a random,           A = a*G
  Receiver: choice c, b random, B = b*G + c*A
  Sender:   k_j = Hash(A, B, a*(B - j*A)); sends Enc(k_j, item_j) for all j
  Receiver: k_c = Hash(A, B, b*A); can open only item c

Receiver privacy: B is a uniformly random point for every choice c.
Sender privacy: computing another k_j requires solving CDH (Hash modelled as random oracle).
"""
import hashlib
import hmac

from zkp import BYTES, add, base, mul, rand, sub, valid_point


def _key(A, B, point):
    return hashlib.sha256(b"fl-ot" + A + B + point).digest()


def _xor(key, data):
    stream = hashlib.shake_256(b"enc" + key).digest(len(data))
    return (int.from_bytes(data, "little") ^ int.from_bytes(stream, "little")).to_bytes(len(data), "little")


def _tag(key, ciphertext):
    return hmac.new(key, ciphertext, hashlib.sha256).digest()


class Sender:
    def __init__(self):
        self.a = rand()
        self.A = base(self.a)

    def encrypt(self, B, items):
        if not valid_point(B):
            raise ValueError("invalid receiver point")
        if len({len(x) for x in items}) != 1:
            raise ValueError("items must have equal length, or the length leaks the choice")
        aB, aA = mul(self.a, B), mul(self.a, self.A)
        out, shift = [], None
        for j, item in enumerate(items):
            # a*(B - j*A) = a*B - j*(a*A)
            point = aB if j == 0 else sub(aB, shift)
            shift = aA if shift is None else add(shift, aA)
            key = _key(self.A, B, point)
            ct = _xor(key, item)
            out.append((ct, _tag(key, ct)))
        return out


class Receiver:
    def __init__(self, choice, A):
        if not valid_point(A):
            raise ValueError("invalid sender point")
        self.choice, self.A, self.b = choice, A, rand()
        self.B = add(base(self.b), mul(choice, A))
        self.key = _key(A, self.B, mul(self.b, A))

    def decrypt(self, ciphertexts, index=None):
        """Returns the item, or None if this key cannot open it."""
        ct, tag = ciphertexts[self.choice if index is None else index]
        if not hmac.compare_digest(tag, _tag(self.key, ct)):
            return None
        return _xor(self.key, ct)


def transfer(items, choice):
    """One full 1-of-N transfer. Returns (item, bytes moved)."""
    sender = Sender()
    receiver = Receiver(choice, sender.A)
    cts = sender.encrypt(receiver.B, items)
    n_bytes = 2 * BYTES + sum(len(c) + len(t) for c, t in cts)
    return receiver.decrypt(cts), n_bytes
