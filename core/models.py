# -*- coding: utf-8 -*-
"""Загрузка обученных моделей (сначала user_data/model, потом встроенные)."""
import os
from .nn import MLP
from .paths import user_dir, resource_path

_cache = {}


def _find(filename):
    for p in (os.path.join(user_dir(), "model", filename), resource_path("model", filename)):
        if os.path.exists(p):
            return p
    return None


def get(name, expected_in):
    key = (name, expected_in)
    if key in _cache:
        return _cache[key]
    path = _find(name + ".json")
    model = MLP.load(path) if path else None
    if model is not None and model.n_in != expected_in:
        model = None
    _cache[key] = model
    return model


def reload():
    _cache.clear()
