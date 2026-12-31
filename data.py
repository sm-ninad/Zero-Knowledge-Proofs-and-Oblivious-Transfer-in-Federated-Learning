
from pathlib import Path

import numpy as np
import pandas as pd

CLASSES = ["N", "S", "V", "F", "Q"]
SIGNAL_LEN = 187


def load_csv(path):
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"{path} not found. See README.md, step 2.")
    raw = pd.read_csv(path, header=None).apply(pd.to_numeric, errors="coerce").to_numpy(np.float32)
    if raw.shape[1] != SIGNAL_LEN + 1:
        raise ValueError(f"Expected {SIGNAL_LEN + 1} columns in {path}, got {raw.shape[1]}")

    x, y = raw[:, :SIGNAL_LEN], raw[:, SIGNAL_LEN]
    # Drop corrupted rows: NaN/inf values, unknown labels, or flat signals.
    valid = (
        np.isfinite(raw).all(axis=1)
        & np.isin(y, np.arange(len(CLASSES)))
        & (x.std(axis=1) > 1e-6)
    )
    x, y = x[valid], y[valid].astype(np.int64)
    print(f"{path.name}: kept {valid.sum()} beats, dropped {(~valid).sum()}")

    # Per-record z-score. Each beat uses only its own statistics, so nothing
    # is shared between clients and nothing leaks from the test set.
    x = (x - x.mean(axis=1, keepdims=True)) / x.std(axis=1, keepdims=True)
    return x[:, None, :], y  # shape: (N, 1, 187)


def load_data(data_dir):
    data_dir = Path(data_dir)
    train = load_csv(data_dir / "mitbih_train.csv")
    test = load_csv(data_dir / "mitbih_test.csv")
    return train, test
