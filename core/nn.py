# -*- coding: utf-8 -*-
"""Маленькая нейросеть (перцептрон с одним скрытым слоем) на чистом Python.

Никаких внешних библиотек не нужно: всё работает «из коробки» и полностью локально.
Вход — «разреженный» словарь {номер_признака: значение}.
"""
import json
import math
import random


def _sigmoid(x):
    if x >= 0:
        return 1.0 / (1.0 + math.exp(-x))
    e = math.exp(x)
    return e / (1.0 + e)


class MLP:
    def __init__(self, n_in, n_hidden=12, seed=1):
        rnd = random.Random(seed)
        self.n_in = n_in
        self.n_hidden = n_hidden
        s1 = 1.0 / math.sqrt(max(1, min(n_in, 40)))
        self.W1 = [[rnd.uniform(-s1, s1) for _ in range(n_hidden)] for _ in range(n_in)]
        self.b1 = [0.0] * n_hidden
        self.W2 = [rnd.uniform(-0.5, 0.5) for _ in range(n_hidden)]
        self.b2 = 0.0

    # ---------- прямой проход ----------
    def _forward(self, x):
        z = list(self.b1)
        W1 = self.W1
        for i, v in x.items():
            if 0 <= i < self.n_in:
                row = W1[i]
                for j in range(self.n_hidden):
                    z[j] += v * row[j]
        h = [math.tanh(t) for t in z]
        o = self.b2
        for j in range(self.n_hidden):
            o += h[j] * self.W2[j]
        return h, _sigmoid(o)

    def predict(self, x):
        """Вероятность класса 1 («фишинг») от 0 до 1."""
        return self._forward(x)[1]

    # ---------- обучение ----------
    def train(self, samples, epochs=30, lr=0.05, l2=1e-4, seed=1, log=None):
        rnd = random.Random(seed)
        data = list(samples)
        for ep in range(epochs):
            rnd.shuffle(data)
            cur_lr = lr * (1.0 - 0.8 * ep / max(1, epochs))
            loss = 0.0
            for x, y in data:
                h, p = self._forward(x)
                p = min(max(p, 1e-7), 1 - 1e-7)
                loss += -(y * math.log(p) + (1 - y) * math.log(1 - p))
                d_o = p - y
                dz = [d_o * self.W2[j] * (1 - h[j] * h[j]) for j in range(self.n_hidden)]
                for j in range(self.n_hidden):
                    self.W2[j] -= cur_lr * (d_o * h[j] + l2 * self.W2[j])
                    self.b1[j] -= cur_lr * dz[j]
                self.b2 -= cur_lr * d_o
                for i, v in x.items():
                    row = self.W1[i]
                    for j in range(self.n_hidden):
                        row[j] -= cur_lr * (dz[j] * v + l2 * row[j])
            if log and (ep % 5 == 0 or ep == epochs - 1):
                log("  эпоха %d/%d, ошибка %.4f" % (ep + 1, epochs, loss / max(1, len(data))))

    def accuracy(self, samples):
        if not samples:
            return 0.0
        ok = sum(1 for x, y in samples if (self.predict(x) >= 0.5) == (y == 1))
        return ok / len(samples)

    # ---------- сохранение ----------
    def save(self, path):
        r = lambda v: round(v, 5)
        data = {
            "n_in": self.n_in,
            "n_hidden": self.n_hidden,
            "W1": [[r(v) for v in row] for row in self.W1],
            "b1": [r(v) for v in self.b1],
            "W2": [r(v) for v in self.W2],
            "b2": r(self.b2),
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f)

    @classmethod
    def load(cls, path):
        try:
            with open(path, encoding="utf-8") as f:
                d = json.load(f)
            m = cls(d["n_in"], d["n_hidden"])
            m.W1, m.b1, m.W2, m.b2 = d["W1"], d["b1"], d["W2"], d["b2"]
            return m
        except Exception:
            return None
