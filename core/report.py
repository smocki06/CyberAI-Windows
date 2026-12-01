# -*- coding: utf-8 -*-
"""Подробный отчёт анализа: структура данных и вывод в Markdown / JSON."""
from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict

from .result import Result, TITLES

ENGINE_VERSION = "2.0"
LEVEL_LABELS = {"ok": "Низкий риск", "warn": "Подозрительно", "danger": "Высокий риск", "info": "Нет данных"}
SEV_MARK = {"bad": "✖", "warn": "▲", "info": "•", "good": "✔"}


def _cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ")


@dataclass
class Finding:
    id: str
    severity: str            # bad | warn | info | good
    category: str
    title: str
    evidence: list = field(default_factory=list)
    weight: int = 0
    explanation: str = ""
    source: str = "rule"     # rule | nn | entity | fusion


@dataclass
class EntityReport:
    kind: str                # url | phone | card | amount | email
    value: str
    display: str = ""
    score: int = 0
    level: str = "info"
    title: str = ""
    reasons: list = field(default_factory=list)


@dataclass
class Report:
    mode: str                # text | url | phone | empty
    subject: str
    score: int
    level: str
    title: str
    summary: str
    confidence: str          # высокая | средняя | низкая
    confidence_notes: list = field(default_factory=list)
    breakdown: list = field(default_factory=list)      # [{"label","value","note"}]
    findings: list = field(default_factory=list)
    entities: list = field(default_factory=list)
    actions: list = field(default_factory=list)
    limitations: list = field(default_factory=list)
    highlights: list = field(default_factory=list)     # [[start, end, category_id]] для подсветки в тексте
    meta: dict = field(default_factory=dict)

    # ---- словари / JSON
    def to_dict(self):
        return asdict(self)

    def to_json(self):
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=2)

    # ---- адаптер к старому формату Result (история, карточка результата)
    def to_result(self):
        kind = self.mode if self.mode in TITLES else "text"
        reasons = []
        for f in self.findings:
            text = f.title
            if f.evidence:
                text += ": " + ", ".join("«%s»" % e for e in f.evidence[:4])
            reasons.append([f.severity, text])
        extra = {"report": self.to_dict(), "spans": [tuple(h) for h in self.highlights],
                 "confidence": self.confidence, "note": "; ".join(self.limitations[:1])}
        return Result(kind, self.subject, self.score, self.level, self.title, reasons, list(self.actions[:4]), extra)

    # ---- Markdown
    def to_markdown(self):
        L = []
        L.append("# Отчёт Cyber AI")
        L.append("")
        if self.level == "info":
            L.append("**Вердикт:** %s" % self.title)
            L.append("")
            L.append(self.summary)
            return "\n".join(L) + "\n"
        L.append("**Вердикт:** %s (риск %d %%, уверенность: %s)" % (self.title, self.score, self.confidence))
        L.append("")
        L.append(self.summary)
        if self.subject:
            L.append("")
            L.append("> " + self.subject.replace("\n", "\n> ")[:600])
        if self.confidence_notes:
            L.append("")
            L.append("Почему такая уверенность: " + "; ".join(self.confidence_notes) + ".")

        if self.breakdown:
            L += ["", "## Как получена оценка", "", "| Шаг | Значение | Пояснение |", "|---|---|---|"]
            for b in self.breakdown:
                L.append("| %s | %s | %s |" % (_cell(b["label"]), _cell(b["value"]), _cell(b.get("note", ""))))

        if self.findings:
            L += ["", "## Находки"]
            for f in self.findings:
                src = {"rule": "правило", "nn": "нейросеть", "entity": "проверка объекта", "fusion": "итог"}.get(f.source, f.source)
                w = ", вес %d" % f.weight if f.weight else ""
                L += ["", "### %s %s" % (SEV_MARK.get(f.severity, "•"), f.title), "*Категория: %s · источник: %s%s*" % (f.category, src, w)]
                if f.evidence:
                    L.append("- Фрагменты: " + ", ".join("«%s»" % e for e in f.evidence))
                if f.explanation:
                    L.append("- " + f.explanation)

        if self.entities:
            L += ["", "## Найденные объекты", "", "| Тип | Значение | Риск | Вердикт |", "|---|---|---|---|"]
            names = {"url": "Ссылка", "phone": "Телефон", "card": "Карта", "amount": "Сумма", "email": "E-mail"}
            for e in self.entities:
                risk = "%d %%" % e.score if e.level != "info" else "—"
                L.append("| %s | %s | %s | %s |" % (names.get(e.kind, e.kind), _cell(e.display or e.value), risk, _cell(e.title)))

        if self.actions:
            L += ["", "## Что делать", ""]
            L += ["%d. %s" % (i, a) for i, a in enumerate(self.actions, 1)]

        if self.limitations:
            L += ["", "## Ограничения проверки", ""]
            L += ["- " + x for x in self.limitations]

        m = self.meta
        L += ["", "---", "Движок Cyber AI %s · модели: ссылки — %s, текст — %s · обработка только на этом компьютере · %s" % (
            m.get("engine", ENGINE_VERSION), m.get("models", {}).get("url", "—"), m.get("models", {}).get("text", "—"), m.get("created", ""))]
        return "\n".join(L) + "\n"
