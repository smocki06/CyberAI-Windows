# -*- coding: utf-8 -*-
"""Единый формат результата проверки."""
from dataclasses import dataclass, field, asdict

SAFE_MAX = 29      # 0..29  — низкий риск
WARN_MAX = 59      # 30..59 — подозрительно, 60+ — высокий риск

TITLES = {
    "url":   {"ok": "Признаков фишинга не найдено", "warn": "Подозрительная ссылка", "danger": "Высокий риск: вероятно, фишинг"},
    "text":  {"ok": "Признаков фишинга не найдено", "warn": "Подозрительный текст", "danger": "Высокий риск: похоже на мошенничество"},
    "phone": {"ok": "Явных признаков риска нет", "warn": "Номер вызывает подозрения", "danger": "Высокий риск: возможное мошенничество"},
}


def level_for(score):
    if score <= SAFE_MAX:
        return "ok"
    if score <= WARN_MAX:
        return "warn"
    return "danger"


@dataclass
class Result:
    kind: str                 # url | text | phone | chat
    subject: str              # что проверяли
    score: int                # 0..100
    level: str                # ok | warn | danger | info
    title: str
    reasons: list = field(default_factory=list)   # [["bad"|"warn"|"info"|"good", "текст"], ...]
    advice: list = field(default_factory=list)
    extra: dict = field(default_factory=dict)

    def to_dict(self):
        return asdict(self)


def make_result(kind, subject, score, reasons, advice=None, extra=None):
    score = max(0, min(100, int(round(score))))
    level = level_for(score)
    return Result(kind, subject, score, level, TITLES[kind][level], reasons, advice or [], extra or {})
