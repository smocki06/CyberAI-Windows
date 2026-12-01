# -*- coding: utf-8 -*-
"""Настройки программы (user_data/settings.json)."""
import json
import os
from .paths import user_dir

DEFAULTS = {
    "use_llm": True,                       # использовать локальную LLM (Ollama), если она запущена
    "ollama_url": "http://127.0.0.1:11434",
    "ollama_model": "qwen2.5:3b",
    "save_chat_history": True,
    "language": "ru",
    "assistant_language": "ru",
}


def _path():
    return os.path.join(user_dir(), "settings.json")


def load():
    data = dict(DEFAULTS)
    try:
        with open(_path(), encoding="utf-8") as f:
            data.update(json.load(f))
    except Exception:
        pass
    return data


def save(data):
    merged = dict(DEFAULTS)
    merged.update(data)
    with open(_path(), "w", encoding="utf-8") as f:
        json.dump(merged, f, ensure_ascii=False, indent=2)
