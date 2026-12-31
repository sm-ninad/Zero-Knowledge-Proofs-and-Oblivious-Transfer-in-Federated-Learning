"""Run the six FL experiments. Example: python main.py --data-dir data"""
import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd
import torch

import fl
import zkp
from data import load_data
from partition import dirichlet_partition, iid_partition, train_val_split
from report import build_report

EXPERIMENTS = ["plain_clean", "zkp_clean", "zkp_ot_clean", "plain_attack", "zkp_attack", "zkp_ot_attack"]


def parse_args():
    p = argparse.ArgumentParser()
    p.add_argument("--data-dir", default="data")
    p.add_argument("--out", default="results")
    p.add_argument("--experiments", nargs="+", default=EXPERIMENTS, choices=EXPERIMENTS)
    p.add_argument("--split", default="noniid", choices=["iid", "noniid"])
    p.add_argument("--clients", type=int, default=5)
    p.add_argument("--rounds", type=int, default=20)
    p.add_argument("--local-epochs", type=int, default=1)
    p.add_argument("--batch-size", type=int, default=128)
    p.add_argument("--lr", type=float, default=1e-3)
    p.add_argument("--alpha", type=float, default=0.5)
    p.add_argument("--public-frac", type=float, default=0.1, help="share of train data that is public")
    p.add_argument("--pretrain-epochs", type=int, default=5)
    p.add_argument("--ot-items", type=int, default=200, help="beats per class in the OT catalogue")
    p.add_argument("--delta", type=float, default=0.01, help="quantization step")
    p.add_argument("--clip", type=float, default=5.0, help="L2 bound on an update")
    p.add_argument("--bits", type=int, default=8, help="bits per quantized value")
    p.add_argument("--malicious", type=int, default=0, help="index of the attacking client")
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--quick", action="store_true", help="5 rounds on a small subset, to check setup")
    return p.parse_args()


def main():
    args = parse_args()
    args.device = "cuda" if torch.cuda.is_available() else "cpu"
    print("device (feature extractor only):", args.device)
    (x, y), (x_test, y_test) = load_data(args.data_dir)
    rng = np.random.default_rng(args.seed)
    if args.quick:
        keep = rng.permutation(len(y))[:12000]
        x, y = x[keep], y[keep]
        args.rounds, args.pretrain_epochs, args.out = 5, 1, args.out + "_quick"

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "config.json").write_text(json.dumps(vars(args), indent=2))

    # Public slice (stratified): pretraining and the OT catalogue. Clients never own it.
    private, public = train_val_split(np.arange(len(y)), y, args.public_frac, rng)
    extractor = fl.pretrain_extractor(x[public], y[public], args.device, args.pretrain_epochs, args.seed)

    y_private = y[private]
    if args.split == "iid":
        parts = iid_partition(y_private, args.clients, rng)
    else:
        parts = dirichlet_partition(y_private, args.clients, args.alpha, rng)

    feats = fl.extract(extractor, x, args.device)
    labels = torch.from_numpy(y)
    clients, counts = [], []
    for part in parts:
        train_idx, val_idx = train_val_split(part, y_private, 0.1, rng)
        tr, va = torch.from_numpy(private[train_idx]), torch.from_numpy(private[val_idx])
        clients.append((feats[tr], labels[tr], feats[va], labels[va]))
        counts.append(np.bincount(y_private[train_idx], minlength=5))
    pd.DataFrame(counts, columns=list("NSVFQ")).to_csv(out / "client_counts.csv", index_label="client")

    # OT catalogue: item k holds public beats of class k; all items have equal size.
    catalog = []
    for k in range(5):
        pool = public[y[public] == k]
        chosen = rng.choice(pool, args.ot_items, replace=len(pool) < args.ot_items)
        catalog.append(x[chosen].astype(np.float32).tobytes())

    test = (fl.extract(extractor, x_test, args.device), y_test)
    bounds = zkp.Bounds(args.delta, args.clip, args.bits)

    for name in args.experiments:
        print(f"\n=== {name} ===")
        mode, scenario = name.rsplit("_", 1)
        history, result = fl.run(mode, scenario == "attack", clients, catalog, test,
                                 extractor, args, bounds)
        run_dir = out / name
        run_dir.mkdir(exist_ok=True)
        pd.DataFrame(history).to_csv(run_dir / "history.csv", index=False)
        (run_dir / "metrics.json").write_text(json.dumps(result, indent=2))
        build_report(out)

    print(f"\nDone. See {out / 'summary.md'}")


if __name__ == "__main__":
    main()
