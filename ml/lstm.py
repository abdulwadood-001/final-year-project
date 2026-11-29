"""
HoneyBot-IoT — a small LSTM in NumPy (Module 8, M8-FE-4 predictive threat scoring).

One LSTM layer + a linear output, trained with backpropagation through time and Adam.
It forecasts the next hours of attack activity for a device from its last WINDOW hours.
Written in NumPy instead of TensorFlow so that the API image stays small and the model
file is a plain .npz (no pickle). `tests/test_ml.py` checks the gradients numerically.

    m = LSTM(n_in=3, n_hidden=16, n_out=6)
    m.fit(X, Y)            # X: (N, T, n_in), Y: (N, n_out)
    m.predict(X)           # (N, n_out)
"""

import numpy as np


def _sig(x):
    return 1.0 / (1.0 + np.exp(-np.clip(x, -30, 30)))


class LSTM:
    def __init__(self, n_in, n_hidden=16, n_out=1, seed=0):
        rng = np.random.default_rng(seed)
        s = 1.0 / np.sqrt(n_in + n_hidden)
        self.p = {
            "W": rng.uniform(-s, s, (n_in + n_hidden, 4 * n_hidden)),     # gates i, f, o, g
            "b": np.zeros(4 * n_hidden),
            "Wy": rng.uniform(-s, s, (n_hidden, n_out)),
            "by": np.zeros(n_out),
        }
        self.p["b"][n_hidden:2 * n_hidden] = 1.0                           # forget-gate bias: remember by default
        self.n_in, self.h, self.n_out = n_in, n_hidden, n_out

    # ── forward ─────────────────────────────────────────────────────────────
    def _forward(self, X):
        N, T, _ = X.shape
        H = self.h
        h, c = np.zeros((N, H)), np.zeros((N, H))
        cache = []
        for t in range(T):
            z = np.concatenate([X[:, t, :], h], axis=1)
            a = z @ self.p["W"] + self.p["b"]
            i, f, o = _sig(a[:, :H]), _sig(a[:, H:2 * H]), _sig(a[:, 2 * H:3 * H])
            g = np.tanh(a[:, 3 * H:])
            c_prev = c
            c = f * c_prev + i * g
            tc = np.tanh(c)
            h = o * tc
            cache.append((z, i, f, o, g, c_prev, tc))
        y = h @ self.p["Wy"] + self.p["by"]
        return y, h, cache

    def predict(self, X):
        return self._forward(np.asarray(X, dtype=float))[0]

    # ── loss + gradients (mean squared error) ───────────────────────────────
    def loss_grad(self, X, Y):
        N = X.shape[0]
        H = self.h
        y, h, cache = self._forward(X)
        diff = y - Y
        loss = float(np.mean(diff ** 2))
        dy = 2.0 * diff / diff.size
        g = {k: np.zeros_like(v) for k, v in self.p.items()}
        g["Wy"] = h.T @ dy
        g["by"] = dy.sum(axis=0)
        dh = dy @ self.p["Wy"].T
        dc = np.zeros((N, H))
        for z, i, f, o, gg, c_prev, tc in reversed(cache):
            do = dh * tc
            dc = dc + dh * o * (1 - tc ** 2)
            di, df, dg = dc * gg, dc * c_prev, dc * i
            da = np.concatenate([di * i * (1 - i), df * f * (1 - f), do * o * (1 - o), dg * (1 - gg ** 2)], axis=1)
            g["W"] += z.T @ da
            g["b"] += da.sum(axis=0)
            dz = da @ self.p["W"].T
            dh = dz[:, self.n_in:]
            dc = dc * f
        return loss, g

    def fit(self, X, Y, epochs=200, lr=0.01, batch=64, seed=0, clip=5.0, verbose=False):
        X, Y = np.asarray(X, float), np.asarray(Y, float)
        rng = np.random.default_rng(seed)
        m = {k: np.zeros_like(v) for k, v in self.p.items()}
        v = {k: np.zeros_like(v) for k, v in self.p.items()}
        step, history = 0, []
        for ep in range(epochs):
            order = rng.permutation(len(X))
            for s in range(0, len(X), batch):
                idx = order[s:s + batch]
                loss, g = self.loss_grad(X[idx], Y[idx])
                norm = np.sqrt(sum(float((x ** 2).sum()) for x in g.values()))
                scale = min(1.0, clip / (norm + 1e-12))
                step += 1
                for k in self.p:                      # Adam
                    gk = g[k] * scale
                    m[k] = 0.9 * m[k] + 0.1 * gk
                    v[k] = 0.999 * v[k] + 0.001 * gk ** 2
                    mh, vh = m[k] / (1 - 0.9 ** step), v[k] / (1 - 0.999 ** step)
                    self.p[k] -= lr * mh / (np.sqrt(vh) + 1e-8)
            history.append(self.loss_grad(X, Y)[0] if len(X) <= 4096 else loss)
            if verbose and ep % 20 == 0:
                print(f"epoch {ep}: loss {history[-1]:.5f}")
        return history

    # ── persistence: plain arrays, no pickle ────────────────────────────────
    def save(self, path, **meta):
        np.savez(path, n_in=self.n_in, n_hidden=self.h, n_out=self.n_out, **self.p,
                 **{f"meta_{k}": np.asarray(v) for k, v in meta.items()})

    @classmethod
    def load(cls, path):
        d = np.load(path, allow_pickle=False)
        m = cls(int(d["n_in"]), int(d["n_hidden"]), int(d["n_out"]))
        for k in m.p:
            m.p[k] = d[k]
        m.meta = {k[5:]: d[k] for k in d.files if k.startswith("meta_")}
        return m
