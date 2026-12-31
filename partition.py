
import numpy as np


def iid_partition(y, k, rng):
    """Stratified split: every client gets about the same class mix."""
    clients = [[] for _ in range(k)]
    for c in np.unique(y):
        idx = rng.permutation(np.where(y == c)[0])
        for i, part in enumerate(np.array_split(idx, k)):
            clients[i].extend(part)
    return [np.array(ix) for ix in clients]


def dirichlet_partition(y, k, alpha, rng, min_size=200):
    """Label and quantity skew. Smaller alpha means more skew."""
    for _ in range(1000):
        clients = [[] for _ in range(k)]
        for c in np.unique(y):
            idx = rng.permutation(np.where(y == c)[0])
            props = rng.dirichlet(np.full(k, alpha))
            cuts = (np.cumsum(props)[:-1] * len(idx)).astype(int)
            for i, part in enumerate(np.split(idx, cuts)):
                clients[i].extend(part)
        if min(len(ix) for ix in clients) >= min_size:
            return [np.array(ix) for ix in clients]
    raise RuntimeError("No valid Dirichlet split found. Raise --alpha or lower --clients.")


def train_val_split(indices, y, val_frac, rng):
    """Stratified split of one client's shard."""
    train, val = [], []
    for c in np.unique(y[indices]):
        idx = rng.permutation(indices[y[indices] == c])
        n_val = int(round(len(idx) * val_frac))
        val.extend(idx[:n_val])
        train.extend(idx[n_val:])
    return np.array(train), np.array(val)
