"""Phase A and B tests: valid vs forged updates, secure aggregation and OT privacy."""
import copy
import random
from pathlib import Path

import numpy as np
import pandas as pd

import fl
import ot
import zkp

DIM, HEADER = 16, b"round=1|client=0"
BOUNDS = zkp.Bounds(delta=0.01, clip=5.0, bits=8)
results = []


def check(phase, name, passed):
    results.append({"phase": phase, "test": name, "passed": bool(passed)})
    print(f"[{'PASS' if passed else 'FAIL'}] {phase}: {name}")


def accepted(proof, header=HEADER):
    return zkp.verify_update(proof, header, BOUNDS, DIM)[0]


def test_zkp():
    good = [random.randint(-100, 100) for _ in range(DIM)]
    proof, _ = zkp.prove_update(good, HEADER, BOUNDS)
    check("ZKP", "valid update accepted", accepted(proof))
    check("ZKP", "value above range rejected",
          not accepted(zkp.prove_update([300] + good[1:], HEADER, BOUNDS)[0]))
    check("ZKP", "value below range rejected",
          not accepted(zkp.prove_update([-300] + good[1:], HEADER, BOUNDS)[0]))
    check("ZKP", "L2 norm above bound rejected (values in range)",
          not accepted(zkp.prove_update([127] * DIM, HEADER, BOUNDS)[0]))
    check("ZKP", "replayed proof rejected", not accepted(proof, b"round=2|client=0"))
    check("ZKP", "proof from another client rejected", not accepted(proof, b"round=1|client=1"))

    bad = copy.deepcopy(proof)
    bad["C"][0] = zkp.commit(5, zkp.rand())
    check("ZKP", "tampered commitment rejected", not accepted(bad))
    bad = copy.deepcopy(proof)
    R1, R2, z1, z2, z3 = bad["square"][0]
    bad["square"][0] = (R1, R2, (z1 + 1) % zkp.L, z2, z3)
    check("ZKP", "tampered response rejected", not accepted(bad))
    bad = copy.deepcopy(proof)
    bad["C"][0] = b"\xff" * 32
    check("ZKP", "invalid curve point rejected", not accepted(bad))
    check("ZKP", "empty proof rejected", not accepted({}))


def test_secure_aggregation():
    clients, dim = 3, fl.DIM
    keys = fl.MaskKeys(clients)
    subs = {}
    for i in range(clients):
        values = [random.randint(-100, 100) for _ in range(dim)]
        blinds = [zkp.rand() for _ in range(dim)]
        C = [zkp.commit(v, r) for v, r in zip(values, blinds)]
        subs[i] = (values, {"C": C}, blinds, 10 * (i + 1))
    ids = list(range(clients))
    total = sum(subs[i][3] for i in ids)
    truth = [sum(subs[i][3] * subs[i][0][t] for i in ids) / total * BOUNDS.delta for t in range(dim)]
    got = fl.secure_aggregate(subs, ids, keys, 1, BOUNDS)
    check("SecAgg", "masks cancel: result equals the weighted average", np.allclose(got, truth))
    try:
        fl.secure_aggregate(subs, ids, keys, 1, BOUNDS, corrupt=True)
        detected = False
    except ValueError:
        detected = True
    check("SecAgg", "altered masked sum detected", detected)


def test_ot(trials=500):
    n = 5
    items = [bytes([k]) * 256 for k in range(n)]
    check("OT", "receiver gets the chosen item (all choices)",
          all(ot.transfer(items, c)[0] == items[c] for c in range(n)))

    sender = ot.Sender()
    receiver = ot.Receiver(2, sender.A)
    cts = sender.encrypt(receiver.B, items)
    check("OT", "sender privacy: other items cannot be opened",
          all(receiver.decrypt(cts, j) is None for j in range(n) if j != 2))

    # Receiver privacy: a sender guessing the choice from B should do no better than chance.
    correct = 0
    for _ in range(trials):
        choice = random.randrange(n)
        B = ot.Receiver(choice, sender.A).B
        correct += (B[0] % n) == choice
    rate = correct / trials
    check("OT", f"receiver privacy sanity check: guess rate {rate:.3f}, chance {1 / n:.3f}",
          abs(rate - 1 / n) < 0.08)


if __name__ == "__main__":
    test_zkp()
    test_secure_aggregation()
    test_ot()
    Path("results").mkdir(exist_ok=True)
    pd.DataFrame(results).to_csv("results/security_tests.csv", index=False)
    print(f"\n{sum(r['passed'] for r in results)}/{len(results)} tests passed")
