# -*- coding: utf-8 -*-
"""Ваши чёрные списки (простые текстовые файлы в user_data)."""
import os
import re
from .paths import user_dir

DOMAINS_FILE = "blacklist_domains.txt"
PHONES_FILE = "blacklist_phones.txt"
HEADER = "# По одной записи в строке. Строки с # игнорируются.\n"


def _path(name):
    return os.path.join(user_dir(), name)


def _read(name):
    p = _path(name)
    if not os.path.exists(p):
        with open(p, "w", encoding="utf-8") as f:
            f.write(HEADER)
        return set()
    items = set()
    with open(p, encoding="utf-8") as f:
        for line in f:
            line = line.split("#", 1)[0].strip().lower()
            if line:
                items.add(line)
    return items


def is_domain_listed(host):
    host = host.lower()
    for d in _read(DOMAINS_FILE):
        if host == d or host.endswith("." + d):
            return True
    return False


def is_phone_listed(digits):
    wanted = {re.sub(r"\D", "", x) for x in _read(PHONES_FILE)}
    return digits in wanted


def _append(name, value):
    _read(name)  # создаст файл, если его нет
    with open(_path(name), "a", encoding="utf-8") as f:
        f.write(value + "\n")


def add_domain(host):
    if not is_domain_listed(host):
        _append(DOMAINS_FILE, host.lower())


def add_phone(digits):
    if not is_phone_listed(digits):
        _append(PHONES_FILE, digits)
