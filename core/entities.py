# -*- coding: utf-8 -*-
"""Поиск «сущностей» в произвольном тексте: ссылки, телефоны, суммы, банковские карты, e-mail.

Всё работает локально, без сети. Номера карт проверяются алгоритмом Луна, поэтому случайные длинные
числа картой не считаются.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from .text_analyzer import URL_RE, PHONE_RE

CARD_RE = re.compile(r"(?<!\d)(?:\d[ \-]?){12,18}\d(?!\d)")
EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
AMOUNT_RE = re.compile(
    r"(?<![\w])(\d{1,3}(?:[ \u00a0]\d{3})+|\d+)(?:[.,](\d{1,2}))?\s*"
    r"(тыс\w*|т\.?р\b|к\b|руб\w*|р\b|₽|тенге|тг|грн|евро|долл\w*|usd|eur|\$|€)", re.I)
PREFIX_AMOUNT_RE = re.compile(r"([$€])\s?(\d[\d,]*(?:\.\d{1,2})?)")
CODE_CTX_RE = re.compile(r"((?:код\w*|пароль|пин-?код|pin|cvv|cvc|code|otp)\D{0,25}?)(\d{3,8})", re.I)


@dataclass
class Entity:
    kind: str
    value: str
    start: int
    end: int
    info: dict = field(default_factory=dict)


@dataclass
class Entities:
    urls: list = field(default_factory=list)
    phones: list = field(default_factory=list)
    cards: list = field(default_factory=list)
    amounts: list = field(default_factory=list)
    emails: list = field(default_factory=list)

    def is_empty(self):
        return not (self.urls or self.phones or self.cards or self.amounts or self.emails)


def luhn_ok(digits):
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _overlaps(a, b):
    return a[0] < b[1] and b[0] < a[1]


def _currency(unit, prefix=None):
    u = (unit or prefix or "").lower()
    if u in ("$", "usd") or u.startswith("долл"):
        return "USD"
    if u in ("€", "eur", "евро"):
        return "EUR"
    if u in ("тенге", "тг"):
        return "KZT"
    if u == "грн":
        return "UAH"
    return "RUB"


def extract_entities(text):
    ents = Entities()
    taken = []

    for m in EMAIL_RE.finditer(text):
        ents.emails.append(Entity("email", m.group(0), m.start(), m.end()))
        taken.append((m.start(), m.end()))

    for m in CARD_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and luhn_ok(digits):
            ents.cards.append(Entity("card", m.group(0), m.start(), m.end(), {"last4": digits[-4:], "digits": len(digits)}))
            taken.append((m.start(), m.end()))

    for m in URL_RE.finditer(text):
        if m.start() > 0 and text[m.start() - 1] == "@":
            continue
        value = m.group(0).rstrip(".,;:!?")
        span = (m.start(), m.start() + len(value))
        if any(_overlaps(span, t) for t in taken):
            continue
        if value not in [u.value for u in ents.urls]:
            ents.urls.append(Entity("url", value, span[0], span[1]))
        taken.append(span)

    for m in PHONE_RE.finditer(text):
        raw = m.group(0).strip()
        digits = re.sub(r"\D", "", raw)
        span = (m.start(), m.end())
        if not 10 <= len(digits) <= 15 or any(_overlaps(span, t) for t in taken):
            continue
        if raw not in [p.value for p in ents.phones]:
            ents.phones.append(Entity("phone", raw, span[0], span[1], {"digits": digits}))
        taken.append(span)

    for m in AMOUNT_RE.finditer(text):
        span = (m.start(), m.end())
        if any(_overlaps(span, t) for t in taken):
            continue
        number = float(m.group(1).replace(" ", "").replace("\u00a0", "") + ("." + m.group(2) if m.group(2) else ""))
        unit = m.group(3).lower()
        if unit.startswith("тыс") or unit in ("к", "тр", "т.р"):
            number *= 1000
        ents.amounts.append(Entity("amount", m.group(0).strip(), span[0], span[1],
                                   {"amount": number, "currency": _currency(unit)}))
    for m in PREFIX_AMOUNT_RE.finditer(text):
        span = (m.start(), m.end())
        if any(_overlaps(span, t) for t in taken):
            continue
        ents.amounts.append(Entity("amount", m.group(0).strip(), span[0], span[1],
                                   {"amount": float(m.group(2).replace(",", "")), "currency": _currency(None, m.group(1))}))
    return ents


# ---------------------------------------------------------------- маскирование (для истории и экспорта)
def mask_cards(text):
    out, last = [], 0
    for c in extract_entities(text).cards:
        out.append(text[last:c.start])
        out.append("•••• •••• •••• " + c.info["last4"])
        last = c.end
    out.append(text[last:])
    return "".join(out)


def mask_codes(text):
    return CODE_CTX_RE.sub(lambda m: m.group(1) + "•" * len(m.group(2)), text)


def mask_sensitive(text):
    return mask_codes(mask_cards(text))
