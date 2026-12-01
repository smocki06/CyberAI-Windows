# -*- coding: utf-8 -*-
"""Пути к папкам программы (работает и из .py, и из собранного .exe)."""
import os
import sys


def app_dir():
    """Папка, где лежит программа (или .exe)."""
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def resource_path(*parts):
    """Файлы, вшитые в .exe (например, готовая модель)."""
    base = getattr(sys, "_MEIPASS", app_dir())
    return os.path.join(base, *parts)


def user_dir():
    """Папка с вашими данными: история, настройки, чёрные списки, дообученная модель."""
    # Keep mutable data outside the installation directory (often Program Files).
    # This lets standard users run the app without elevation and preserves data on updates.
    if os.name == "nt":
        root = os.environ.get("LOCALAPPDATA") or os.path.expanduser(r"~\AppData\Local")
        path = os.path.join(root, "CyberAI", "user_data")
    else:
        path = os.path.join(os.path.expanduser("~"), ".cyberai", "user_data")
    os.makedirs(path, exist_ok=True)
    return path
