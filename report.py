"""Tables and figures built from the saved results."""
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

from data import CLASSES

METRICS = ["accuracy", "precision_macro", "precision_weighted", "recall_macro",
           "recall_weighted", "f1_macro", "f1_weighted"]


def _save(fig, path):
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def build_report(out):
    out = Path(out)
    runs = {p.parent.name: json.loads(p.read_text()) for p in sorted(out.glob("*/metrics.json"))}
    if not runs:
        return

    metrics = pd.DataFrame({n: {k: r[k] for k in METRICS} for n, r in runs.items()}).T
    metrics.to_csv(out / "summary.csv", index_label="experiment")
    text = "## Test metrics\n\n" + metrics.to_markdown(floatfmt=".4f") + "\n"

    for key, title in [("per_class_recall", "Per-class recall"), ("per_class_f1", "Per-class F1")]:
        table = pd.DataFrame({n: r[key] for n, r in runs.items()}, index=CLASSES).T
        text += f"\n## {title}\n\n" + table.to_markdown(floatfmt=".4f") + "\n"

    overhead = pd.DataFrame({n: {
        "prove s/client": r["overhead"]["prove_s"],
        "verify s/client": r["overhead"]["verify_s"],
        "proof KB/client": r["overhead"]["proof_bytes"] / 1000,
        "secure agg s/round": r["overhead"]["secagg_s"],
        "OT s/client": r["overhead"]["ot_s"],
        "OT KB/client": r["overhead"]["ot_bytes"] / 1000,
        "total s/round": r["overhead"]["round_s"],
        "fraction clipped": r["overhead"]["clipped"],
    } for n, r in runs.items()}).T
    overhead.to_csv(out / "overhead.csv", index_label="experiment")
    text += "\n## Overhead (means)\n\n" + overhead.to_markdown(floatfmt=".3f") + "\n"

    rows = []
    for name, r in runs.items():
        log = pd.DataFrame(r["attack_log"])
        if log.empty:
            continue
        for attack, group in log.groupby("attack", sort=False):
            rows.append({"experiment": name, "attack": attack, "submitted": len(group),
                         "rejected": int(group["rejected"].sum()),
                         "rejection rate": group["rejected"].mean()})
        invalid = log[log["attack"] != "sign_flip"]
        if len(invalid):
            rows.append({"experiment": name, "attack": "ALL INVALID (excl. sign_flip)",
                         "submitted": len(invalid), "rejected": int(invalid["rejected"].sum()),
                         "rejection rate": invalid["rejected"].mean()})
    if rows:
        rejection = pd.DataFrame(rows)
        rejection.to_csv(out / "rejection.csv", index=False)
        text += "\n## Malicious update rejection\n\n" + rejection.to_markdown(index=False, floatfmt=".2f") + "\n"
    honest = sum(r["honest_submissions"] for n, r in runs.items() if not n.startswith("plain"))
    wrong = sum(r["honest_rejected"] for r in runs.values())
    text += f"\nHonest updates wrongly rejected by ZKP: {wrong} of {honest}\n"
    (out / "summary.md").write_text(text)

    for scenario in ("clean", "attack"):
        names = [n for n in runs if n.endswith(scenario)]
        if not names:
            continue
        for metric in ("f1_macro", "accuracy"):
            fig, ax = plt.subplots(figsize=(7, 4.5))
            styles = ["-", "--", ":"]
            for i, name in enumerate(names):
                h = pd.read_csv(out / name / "history.csv")
                ax.plot(h["round"], h[metric], styles[i % 3], label=name)
            ax.set(xlabel="communication round", ylabel=metric, title=f"{scenario} setting")
            ax.grid(alpha=0.3)
            ax.legend()
            _save(fig, out / f"curve_{metric}_{scenario}.png")

    zk = overhead[overhead["proof KB/client"] > 0]
    if len(zk):
        fig, ax = plt.subplots(figsize=(8, 4.5))
        zk[["prove s/client", "verify s/client", "secure agg s/round", "OT s/client"]].plot.bar(ax=ax)
        ax.set_ylabel("seconds")
        ax.tick_params(axis="x", rotation=15)
        _save(fig, out / "overhead_time.png")

    for name, r in runs.items():
        cm = np.array(r["confusion_matrix"])
        norm = cm / np.maximum(cm.sum(axis=1, keepdims=True), 1)
        fig, ax = plt.subplots(figsize=(5.5, 4.5))
        fig.colorbar(ax.imshow(norm, cmap="Blues", vmin=0, vmax=1))
        for i in range(5):
            for j in range(5):
                ax.text(j, i, f"{cm[i, j]}\n{norm[i, j]:.2f}", ha="center", va="center", fontsize=8,
                        color="white" if norm[i, j] > 0.5 else "black")
        ax.set_xticks(range(5), CLASSES)
        ax.set_yticks(range(5), CLASSES)
        ax.set(title=name, xlabel="predicted", ylabel="true")
        _save(fig, out / name / "confusion_matrix.png")
