# -*- coding: utf-8 -*-
"""Обучение моделей. Можно запускать из train_model.py или из программы."""
from __future__ import annotations

import csv
import os
import random

from .nn import MLP
from . import dataset, url_checker, text_analyzer, models


def _read_csv(path):
    rows = []
    with open(path, encoding="utf-8-sig", newline="") as f:
        for row in csv.reader(f):
            if len(row) < 2:
                continue
            label = row[-1].strip().lower()
            if label in ("1", "phishing", "phish", "bad", "scam", "fraud"):
                y = 1
            elif label in ("0", "legit", "good", "benign", "safe", "ham"):
                y = 0
            else:
                continue  # заголовок или мусор
            rows.append((",".join(row[:-1]).strip(), y))
    return rows


def _split(items, seed=3, ratio=0.85):
    rnd = random.Random(seed)
    items = list(items)
    rnd.shuffle(items)
    k = int(len(items) * ratio)
    return items[:k], items[k:]


def train_url(out_dir, csv_path=None, log=print):
    raw = _read_csv(csv_path) if csv_path else dataset.make_urls()
    log("Ссылки: %d примеров%s" % (len(raw), " (из %s)" % csv_path if csv_path else " (демонстрационные)"))
    samples = []
    for url, y in raw:
        s = url_checker.extract_signals(url)
        if s:
            samples.append((url_checker.to_features(s), y))
    train, test = _split(samples)
    model = MLP(url_checker.N_FEATURES, 10, seed=5)
    model.train(train, epochs=40, lr=0.05, log=log)
    log("Точность на отложенной выборке (ссылки): %.1f%%" % (100 * model.accuracy(test)))
    os.makedirs(out_dir, exist_ok=True)
    model.save(os.path.join(out_dir, url_checker.MODEL_NAME + ".json"))
    return model


def train_text(out_dir, csv_path=None, log=print):
    raw = _read_csv(csv_path) if csv_path else dataset.make_texts()
    log("Тексты: %d примеров%s" % (len(raw), " (из %s)" % csv_path if csv_path else " (демонстрационные)"))
    samples = [(text_analyzer.text_features(t), y) for t, y in raw if t]
    train, test = _split(samples)
    model = MLP(text_analyzer.N_FEATURES, 12, seed=9)
    model.train(train, epochs=25, lr=0.05, log=log)
    log("Точность на отложенной выборке (тексты): %.1f%%" % (100 * model.accuracy(test)))
    os.makedirs(out_dir, exist_ok=True)
    model.save(os.path.join(out_dir, text_analyzer.MODEL_NAME + ".json"))
    return model


def train_all(out_dir, url_csv=None, text_csv=None, log=print):
    train_url(out_dir, url_csv, log)
    train_text(out_dir, text_csv, log)
    models.reload()
