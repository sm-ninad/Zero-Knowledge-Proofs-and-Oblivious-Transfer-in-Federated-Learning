"""Phase C: FedAvg on the classification head, with optional ZKP, secure aggregation and OT."""
import hashlib
import time

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from sklearn.metrics import accuracy_score, confusion_matrix, precision_recall_fscore_support

import ot
import zkp
from model import ECGNet

N_CLASSES, FEATURES = 5, 64
DIM = FEATURES * N_CLASSES + N_CLASSES       # 325 federated parameters
# One attack per round, in turn. The first four are invalid updates; sign_flip is
# malicious but inside the bounds, so a norm proof is not expected to catch it.
ATTACKS = ["boosted", "over_norm", "tampered", "replayed", "sign_flip"]


# ---------- feature extractor ----------
def pretrain_extractor(x, y, device, epochs, seed):
    """Train on the public slice only, then freeze everything except the last layer."""
    torch.manual_seed(seed)
    model = ECGNet().to(device)
    opt = torch.optim.Adam(model.parameters(), lr=1e-3)
    x, y = torch.from_numpy(x).to(device), torch.from_numpy(y).to(device)
    for epoch in range(epochs):
        model.train()
        for batch in torch.randperm(len(y), device=device).split(128):
            opt.zero_grad()
            F.cross_entropy(model(x[batch]), y[batch]).backward()
            opt.step()
        print(f"  pretraining epoch {epoch + 1}/{epochs} done")
    model.eval()
    return nn.Sequential(model.features, *list(model.head.children())[:-1]).eval()


@torch.no_grad()
def extract(extractor, x, device):
    return torch.cat([extractor(b.to(device)).cpu() for b in torch.from_numpy(x).split(2048)])


# ---------- head parameters ----------
def get_vector(head):
    return torch.cat([p.detach().flatten() for p in head.parameters()]).numpy().astype(np.float64)


def set_vector(head, vec):
    w = FEATURES * N_CLASSES
    with torch.no_grad():
        head.weight.copy_(torch.from_numpy(vec[:w].reshape(N_CLASSES, FEATURES)).float())
        head.bias.copy_(torch.from_numpy(vec[w:]).float())


def local_update(global_vec, feats, labels, args, generator):
    head = nn.Linear(FEATURES, N_CLASSES)
    set_vector(head, global_vec)
    opt = torch.optim.Adam(head.parameters(), lr=args.lr)
    for _ in range(args.local_epochs):
        for batch in torch.randperm(len(labels), generator=generator).split(args.batch_size):
            opt.zero_grad()
            F.cross_entropy(head(feats[batch]), labels[batch]).backward()
            opt.step()
    return get_vector(head) - global_vec


# ---------- quantization and attacks ----------
def quantize(delta_w, bounds):
    """Clip to the L2 and L-infinity bounds, then round toward zero so both still hold."""
    norm = np.linalg.norm(delta_w)
    scaled = delta_w * min(1.0, bounds.clip / (norm + 1e-12))
    limit = (bounds.half - 1) * bounds.delta
    clipped = np.clip(scaled, -limit, limit)
    return np.trunc(clipped / bounds.delta).astype(np.int64), bool(norm > bounds.clip)


def poisoned(kind, delta_w, bounds):
    """The update a malicious client tries to submit."""
    if kind == "over_norm":      # every value in range, but the vector is too long
        return np.full_like(delta_w, (bounds.half - 1) * bounds.delta)
    if kind == "sign_flip":
        return -delta_w
    return -50.0 * delta_w       # boosted / tampered / replayed


def malicious_proof(kind, delta_w, header, old_header, bounds):
    """What the attacker sends to the verifier: (values, proof, blinds)."""
    if kind in ("boosted", "over_norm"):       # try to prove an out-of-bound vector
        values = np.trunc(poisoned(kind, delta_w, bounds) / bounds.delta).astype(np.int64)
        return values, *zkp.prove_update(values, header, bounds)
    target = poisoned(kind, delta_w, bounds) if kind == "sign_flip" else delta_w
    values, _ = quantize(target, bounds)
    # A replay is a perfectly valid proof, but made for the previous round.
    proof, blinds = zkp.prove_update(values, old_header if kind == "replayed" else header, bounds)
    if kind == "tampered":                     # swap one commitment after proving
        proof["C"][0] = zkp.commit(bounds.half - 1, zkp.rand())
    return values, proof, blinds


# ---------- secure aggregation ----------
class MaskKeys:
    """Diffie-Hellman keys; each pair of clients shares a secret the server never learns."""

    def __init__(self, n_clients):
        self.secret = [zkp.rand() for _ in range(n_clients)]
        self.public = [zkp.base(s) for s in self.secret]

    def mask(self, i, accepted, rnd, length):
        total = [0] * length
        for j in accepted:
            if j == i:
                continue
            shared = zkp.mul(self.secret[i], self.public[j])
            stream = hashlib.shake_256(b"mask" + shared + rnd.to_bytes(4, "little")).digest(64 * length)
            sign = 1 if i < j else -1        # the two sides of a pair cancel in the sum
            for t in range(length):
                total[t] = (total[t] + sign * int.from_bytes(stream[64 * t:64 * t + 64], "little")) % zkp.L
        return total


def secure_aggregate(subs, accepted, keys, rnd, bounds, corrupt=False):
    """subs[i] = (values, proof, blinds, n_i). The server only sees masked sums."""
    Y, R = [0] * DIM, [0] * DIM
    for i in accepted:
        values, _, blinds, n = subs[i]
        m = keys.mask(i, accepted, rnd, 2 * DIM)
        masked_v = [(n * int(v) + m[t]) % zkp.L for t, v in enumerate(values)]
        masked_r = [(n * r + m[DIM + t]) % zkp.L for t, r in enumerate(blinds)]
        Y = [(a + b) % zkp.L for a, b in zip(Y, masked_v)]
        R = [(a + b) % zkp.L for a, b in zip(R, masked_r)]
    if corrupt:
        Y[0] = (Y[0] + 1) % zkp.L
    # The masked sums must open the weighted sum of the *verified* commitments.
    for t in range(DIM):
        expected = zkp.ID
        for i in accepted:
            expected = zkp.add(expected, zkp.mul(subs[i][3], subs[i][1]["C"][t]))
        if zkp.commit(Y[t], R[t]) != expected:
            raise ValueError("aggregate does not match the verified commitments")
    total_n = sum(subs[i][3] for i in accepted)
    signed = np.array([y - zkp.L if y > zkp.L // 2 else y for y in Y], dtype=np.float64)
    return signed * bounds.delta / total_n


# ---------- metrics ----------
def evaluate(vec, feats, y_true):
    head = nn.Linear(FEATURES, N_CLASSES)
    set_vector(head, vec)
    with torch.no_grad():
        pred = head(feats).argmax(1).numpy()
    labels = list(range(N_CLASSES))
    out = {"accuracy": accuracy_score(y_true, pred)}
    for avg in ("macro", "weighted"):
        p, r, f, _ = precision_recall_fscore_support(y_true, pred, labels=labels, average=avg,
                                                     zero_division=0)
        out.update({f"precision_{avg}": p, f"recall_{avg}": r, f"f1_{avg}": f})
    _, r, f, _ = precision_recall_fscore_support(y_true, pred, labels=labels, average=None,
                                                 zero_division=0)
    out["per_class_recall"], out["per_class_f1"] = r.tolist(), f.tolist()
    out["confusion_matrix"] = confusion_matrix(y_true, pred, labels=labels).tolist()
    return out


# ---------- federated loop ----------
def run(mode, attack, clients, catalog, test, extractor, args, bounds):
    """mode: plain | zkp | zkp_ot. clients: list of (features, labels, val_features, val_labels)."""
    feats_test, y_test = test
    torch.manual_seed(args.seed)
    generator = torch.Generator().manual_seed(args.seed)
    global_vec = get_vector(nn.Linear(FEATURES, N_CLASSES))
    keys = MaskKeys(len(clients))
    history, attack_log = [], []
    stats = {"prove_s": [], "verify_s": [], "proof_bytes": [], "secagg_s": [],
             "ot_s": [], "ot_bytes": [], "clipped": [], "round_s": []}
    honest_total = honest_rejected = 0

    for rnd in range(1, args.rounds + 1):
        start = time.perf_counter()
        kind = ATTACKS[(rnd - 1) % len(ATTACKS)] if attack else None
        subs, accepted = {}, []

        for i, (feats, labels, _, _) in enumerate(clients):
            n_i = len(labels)                  # weight = real local sample count
            if mode == "zkp_ot":
                # Privately fetch public examples of the class this client has least of.
                want = int(np.argmin(np.bincount(labels.numpy(), minlength=N_CLASSES)))
                t0 = time.perf_counter()
                blob, moved = ot.transfer(catalog, want)
                stats["ot_s"].append(time.perf_counter() - t0)
                stats["ot_bytes"].append(moved)
                signals = np.frombuffer(blob, np.float32).reshape(-1, 1, 187).copy()
                feats = torch.cat([feats, extract(extractor, signals, args.device)])
                labels = torch.cat([labels, torch.full((len(signals),), want)])

            delta_w = local_update(global_vec, feats, labels, args, generator)
            is_bad = attack and i == args.malicious

            if mode == "plain":
                subs[i] = (poisoned(kind, delta_w, bounds) if is_bad else delta_w, n_i)
                accepted.append(i)
                if is_bad:
                    attack_log.append({"round": rnd, "attack": kind, "rejected": False, "reason": "no check"})
                else:
                    honest_total += 1
                continue

            header = f"round={rnd}|client={i}".encode()
            t0 = time.perf_counter()
            if is_bad:
                old_header = f"round={rnd - 1}|client={i}".encode()
                values, proof, blinds = malicious_proof(kind, delta_w, header, old_header, bounds)
            else:
                values, clipped = quantize(delta_w, bounds)
                stats["clipped"].append(clipped)
                proof, blinds = zkp.prove_update(values, header, bounds)
                stats["prove_s"].append(time.perf_counter() - t0)
            t0 = time.perf_counter()
            ok, reason = zkp.verify_update(proof, header, bounds, DIM)
            elapsed = time.perf_counter() - t0
            if not is_bad:                     # early rejections would skew the timing
                stats["verify_s"].append(elapsed)
                stats["proof_bytes"].append(zkp.proof_bytes(proof))
                honest_total += 1
                honest_rejected += not ok
            else:
                attack_log.append({"round": rnd, "attack": kind, "rejected": not ok, "reason": reason})
            if ok:
                subs[i] = (values, proof, blinds, n_i)
                accepted.append(i)

        if mode == "plain":
            total = sum(subs[i][1] for i in accepted)
            step = sum(subs[i][0] * (subs[i][1] / total) for i in accepted)
        elif len(accepted) >= 2:               # a single update would be exposed by the sum
            t0 = time.perf_counter()
            step = secure_aggregate(subs, accepted, keys, rnd, bounds)
            stats["secagg_s"].append(time.perf_counter() - t0)
        else:
            step = np.zeros(DIM)
        global_vec = global_vec + step
        stats["round_s"].append(time.perf_counter() - start)

        metrics = evaluate(global_vec, feats_test, y_test)
        val_f = torch.cat([c[2] for c in clients])
        val_y = torch.cat([c[3] for c in clients]).numpy()
        val = evaluate(global_vec, val_f, val_y)
        history.append({"round": rnd, "accuracy": metrics["accuracy"], "f1_macro": metrics["f1_macro"],
                        "f1_weighted": metrics["f1_weighted"], "val_f1_macro": val["f1_macro"],
                        "accepted": len(accepted), "attack": kind or ""})
        note = f"  attack={kind} rejected={attack_log[-1]['rejected']}" if attack else ""
        print(f"  round {rnd:>2}/{args.rounds}  acc {metrics['accuracy']:.4f}  "
              f"macro-F1 {metrics['f1_macro']:.4f}{note}", flush=True)

    mean = {k: float(np.mean(v)) if v else 0.0 for k, v in stats.items()}
    result = {**metrics, "overhead": mean, "honest_submissions": honest_total,
              "honest_rejected": int(honest_rejected), "attack_log": attack_log}
    return history, result
