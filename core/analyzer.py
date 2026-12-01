# -*- coding: utf-8 -*-
"""Единый гибридный анализатор Cyber AI.

Гибрид = три слоя, всё локально:
  1. правила (понятные признаки, цитаты из текста);
  2. локальные нейросети (вероятность по ссылке и по тексту);
  3. объединение с «полами» для опасных комбинаций + оценка уверенности.
Результат — подробный Report (см. core/report.py). Никаких обращений в сеть.

Пример:
    from core.analyzer import analyze
    report = analyze("быстро скинь нам 5000 рублей")
    print(report.to_markdown())
"""
from __future__ import annotations

import datetime
import os
import re
import time

from . import entities as ent_mod
from . import models, phone_checker, text_analyzer, url_checker
from .paths import user_dir
from .report import ENGINE_VERSION, EntityReport, Finding, Report
from .result import TITLES, level_for

EXPLAIN = {
    "urgency": "Мошенники торопят, чтобы вы не успели подумать и проверить.",
    "threat": "Угрозы блокировки, ареста или потери денег — приём давления.",
    "credentials": "Настоящие банки и сервисы не просят пароли, коды из SMS и данные карты в сообщениях и звонках.",
    "authority": "Ссылка на банк, полицию или госорган нужна, чтобы вызвать доверие и страх.",
    "reward": "Приз, выплата или компенсация, о которых вы не просили, — типичная приманка.",
    "link_push": "Призыв перейти по ссылке: цель — завести вас на поддельную страницу.",
    "secrecy": "Просьба молчать нужна, чтобы вы не посоветовались с близкими или банком.",
    "money": "Просьба перевести деньги, оплатить «комиссию» или перейти на «безопасный счёт» — главный признак мошенничества.",
    "money_request": "Прямая просьба прислать деньги. Между знакомыми это бывает обычным делом, но вместе со срочностью или нажимом — тревожный сигнал.",
    "invest": "Гарантированный доход и быстрый заработок не бывают честными обещаниями.",
    "install": "Программы удалённого доступа и установка приложений по просьбе незнакомых людей дают им контроль над устройством.",
    "family": "Просьбы о деньгах «от родных» с нового номера — частая схема.",
}

ACTIONS_BY_CATEGORY = {
    "money_request": "Не переводите деньги сразу. Свяжитесь с человеком другим способом (позвоните по номеру, который знаете сами). Если уже перевели — немедленно позвоните в банк по номеру с карты и попросите отменить операцию, затем подайте заявление в полицию.",
    "money": "Не переводите деньги и не платите «комиссии». Если уже перевели — сразу звоните в банк по номеру с обратной стороны карты, затем в полицию.",
    "credentials": "Не называйте коды из SMS, пароли и данные карты. Если уже назвали — смените пароль, завершите чужие сеансы и позвоните в банк.",
    "install": "Не устанавливайте программы удалённого доступа (AnyDesk, TeamViewer и т. п.). Если уже установили — отключите интернет, удалите программу, смените пароли с другого устройства и позвоните в банк.",
    "authority": "Банк, полиция и госорганы не просят коды и перевод на «безопасный счёт». Завершите разговор и перезвоните сами по официальному номеру.",
    "family": "Позвоните этому человеку по номеру, который знаете сами, или задайте вопрос, ответ на который знает только он.",
    "link_push": "Не переходите по ссылке из сообщения — откройте нужный сервис вручную через закладку или поиск.",
}

URL_ONLY_RE = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?:/\S*)?")
PHONE_ONLY_RE = re.compile(r"\+?[\d\s().-]{6,22}")


# ---------------------------------------------------------------- вспомогательное
def _model_source(name):
    custom = os.path.join(user_dir(), "model", name + ".json")
    return "дообученная" if os.path.exists(custom) else "встроенная (демонстрационные данные)"


def _detect_mode(text):
    if re.match(r"^(javascript|data|vbscript):", text, re.I):
        return "url"
    if URL_ONLY_RE.fullmatch(text):
        return "url"
    if PHONE_ONLY_RE.fullmatch(text) and 6 <= len(re.sub(r"\D", "", text)) <= 15:
        return "phone"
    if not re.search(r"\s", text) and url_checker.extract_signals(text) is not None:
        return "url"
    return "text"


def _confidence_name(c):
    return {0: "низкая", 1: "средняя", 2: "высокая"}[c]


def _nn_finding(prefix, p):
    sev = "bad" if p >= 0.7 else "warn" if p >= 0.4 else "info"
    return Finding("nn_" + prefix, sev, "Нейросеть", "Нейросеть: вероятность %d %%" % round(p * 100), [], round(p * 100),
                   "Локальная нейросеть сравнивает вход с примерами из обучения. Это статистика, а не доказательство.", "nn")


def _entity_report_from_result(kind, value, res):
    return EntityReport(kind, value, res.extra.get("display") or value[:80], res.score, res.level, res.title,
                        [r for r in res.reasons if r[0] in ("bad", "warn")][:4])


def _finding_from_entity(kind_ru, value, res):
    sev = {"danger": "bad", "warn": "warn", "ok": "good"}.get(res.level, "info")
    ev = [t for s, t in res.reasons if s in ("bad", "warn")][:3]
    return Finding("entity_" + res.kind, sev, kind_ru, "%s %s — %s (риск %d %%)" % (kind_ru, value[:60], res.title.lower(), res.score),
                   ev, res.score, "Подробности — в таблице «Найденные объекты».", "entity")


def _base_meta(started, language):
    return {
        "engine": ENGINE_VERSION, "language": language, "local_only": True, "llm": None,
        "created": datetime.datetime.now().isoformat(timespec="seconds"),
        "duration_ms": int((time.time() - started) * 1000),
        "models": {"url": _model_source("url_model") if models.get(url_checker.MODEL_NAME, url_checker.N_FEATURES) else "не найдена",
                   "text": _model_source("text_model") if models.get(text_analyzer.MODEL_NAME, text_analyzer.N_FEATURES) else "не найдена"},
        "phonenumbers": phone_checker.phonenumbers is not None,
    }


def _limitations(mode, has_urls, has_phones, meta, short_text=False):
    out = []
    if has_urls or mode == "url":
        out.append("Сайты по ссылкам не открывались: оценка основана только на виде адреса.")
    if has_phones or mode == "phone":
        out.append("База жалоб на номера не используется; владелец номера не определяется, а сам номер звонящего могут подменить.")
        if not meta["phonenumbers"]:
            out.append("Библиотека phonenumbers не найдена — номера проверены упрощённо. Установите её: python -m pip install -r requirements.txt")
    if mode == "text":
        out.append("Оценка текста — правила и статистика, а не доказательство. Новые схемы и другие языки могут не распознаваться.")
    if short_text:
        out.append("Текст очень короткий: контекста для надёжной оценки мало.")
    if "демонстр" in meta["models"]["text"] or "демонстр" in meta["models"]["url"]:
        out.append("Встроенная нейросеть обучена на демонстрационных данных. Для большей точности дообучите её: python train_model.py (см. README).")
    if "не найдена" in (meta["models"]["text"], meta["models"]["url"]):
        out.append("Файл модели нейросети не найден: использованы только правила.")
    return out


def _empty(text, started, language):
    meta = _base_meta(started, language)
    return Report("empty", "", 0, "info", "Нет данных для анализа", "Вставьте ссылку, номер телефона или текст сообщения.",
                  "низкая", [], [], [], [], [], [], [], meta)


# ---------------------------------------------------------------- режимы
def _analyze_url_mode(text, started, language):
    res = url_checker.analyze_url(text)
    meta = _base_meta(started, language)
    if res.level == "info":
        r = _empty(text, started, language)
        r.mode, r.title, r.summary = "url", res.title, "; ".join(t for _, t in res.reasons)
        return r
    fu = res.extra.get("fusion", {})
    nn = fu.get("nn")
    steps = [{"label": "Правила по адресу", "value": "%d %%" % fu.get("rules", res.extra.get("rules", 0)), "note": "признаки подделки в самом адресе"}]
    if nn is not None:
        steps.append({"label": "Нейросеть по адресу", "value": "%d %%" % round(nn * 100), "note": "локальная модель"})
        steps.append({"label": "Смешение 50/50", "value": str(fu.get("blend")), "note": "среднее правил и нейросети"})
    if fu.get("hard") and res.score > fu.get("blend", 0):
        steps.append({"label": "Жёсткие признаки подделки", "value": "минимум 65", "note": "IP-адрес, «@», подмена букв или похожее имя бренда"})
    if fu.get("blacklisted"):
        steps.append({"label": "Чёрный список", "value": "100", "note": "домен добавлен вами"})
    if fu.get("trusted_cap"):
        steps.append({"label": "Известный сервис", "value": "не выше 10", "note": "домен из списка известных сайтов"})
    steps.append({"label": "Итог", "value": "%d %%" % res.score, "note": res.title})

    findings = [Finding("url_signal", s, "Адрес ссылки", t, [], 0, "", "rule") for s, t in res.reasons if not t.startswith("Нейросеть оценила")]
    if nn is not None:
        findings.append(_nn_finding("url", nn))

    conf, notes = 2, []
    if nn is None:
        conf = 1
        notes.append("модель нейросети не найдена")
    elif abs(fu.get("rules", 0) - nn * 100) > 40:
        conf = 1
        notes.append("правила и нейросеть заметно расходятся")
    if not notes:
        notes.append("правила и нейросеть согласуются")
    ent = [_entity_report_from_result("url", text, res)]
    summary = {"danger": "Адрес очень похож на фишинговый.", "warn": "В адресе есть подозрительные признаки.",
               "ok": "Явных признаков фишинга в адресе не найдено."}[res.level]
    return Report("url", text[:300], res.score, res.level, res.title, summary, _confidence_name(conf), notes, steps, findings, ent,
                  list(res.advice), _limitations("url", False, False, meta), [], meta)


def _analyze_phone_mode(text, started, language):
    res = phone_checker.analyze_phone(text, language=language)
    meta = _base_meta(started, language)
    if res.level == "info":
        r = _empty(text, started, language)
        r.mode, r.title = "phone", res.title
        r.summary = "; ".join(t for _, t in res.reasons[:2])
        r.limitations = _limitations("phone", False, True, meta)
        return r
    steps = [{"label": "Проверка формата номера", "value": "%d %%" % res.score,
              "note": "упрощённая" if res.extra.get("fallback") else "по плану нумерации (phonenumbers)"}]
    if res.score == 100:
        steps.append({"label": "Чёрный список", "value": "100", "note": "номер добавлен вами"})
    steps.append({"label": "Итог", "value": "%d %%" % res.score, "note": res.title})
    findings = [Finding("phone_signal", s, "Номер телефона", t, [], 0, "", "rule") for s, t in res.reasons]
    summary = "Формат номера не вызывает вопросов, но это не подтверждает личность звонящего." if res.level == "ok" else \
        "У номера есть признаки, на которые стоит обратить внимание."
    return Report("phone", text[:60], res.score, res.level, res.title, summary, "средняя",
                  ["проверяется только формат: репутация и владелец номера не определяются"], steps, findings,
                  [_entity_report_from_result("phone", text, res)], list(res.advice), _limitations("phone", False, True, meta), [], meta)


def _analyze_text_mode(text, started, language):
    tres = text_analyzer.analyze_text(text)
    meta = _base_meta(started, language)
    if tres.level == "info":
        r = _empty(text, started, language)
        r.mode = "text"
        return r
    ents = ent_mod.extract_entities(text)
    fu = tres.extra.get("fusion", {})
    ids = tres.extra.get("marker_ids", {})
    cats = set(ids)
    nn = fu.get("nn")
    masked = ent_mod.mask_sensitive(text)

    # --- находки по словам-маркерам
    findings = []
    for cat, words in sorted(ids.items(), key=lambda kv: -text_analyzer.MARKERS[kv[0]][1]):
        name, weight, _ = text_analyzer.MARKERS[cat]
        bonus = min(5, 2 * (len(words) - 1))
        findings.append(Finding(cat, "bad" if weight >= 25 else "warn", name, name, list(words)[:6], weight + bonus, EXPLAIN.get(cat, ""), "rule"))
    if nn is not None:
        findings.append(_nn_finding("text", nn))

    # --- объекты: ссылки и телефоны с собственными вердиктами
    entity_reports, worst_url, worst_phone = [], 0, 0
    for u in ents.urls[:8]:
        r = url_checker.analyze_url(u.value)
        if r.level == "info":
            continue
        worst_url = max(worst_url, r.score)
        entity_reports.append(_entity_report_from_result("url", u.value, r))
        if r.level != "ok":
            findings.append(_finding_from_entity("Ссылка", u.value, r))
    for p in ents.phones[:5]:
        r = phone_checker.analyze_phone(p.value, language=language)
        if r.level == "info":
            continue
        worst_phone = max(worst_phone, r.score)
        entity_reports.append(_entity_report_from_result("phone", p.value, r))
        if r.level != "ok":
            findings.append(_finding_from_entity("Номер", p.value, r))
    for c in ents.cards:
        entity_reports.append(EntityReport("card", "•••• " + c.info["last4"], "•••• •••• •••• " + c.info["last4"], 0, "info",
                                           "Номер банковской карты (прошёл проверку контрольной суммы)"))
    for a in ents.amounts[:6]:
        entity_reports.append(EntityReport("amount", a.value, "%s (≈ %s %s)" % (a.value, format(int(a.info["amount"]), ",").replace(",", " "), a.info["currency"]),
                                           0, "info", "Сумма в тексте"))
    for e in ents.emails[:4]:
        entity_reports.append(EntityReport("email", e.value, e.value, 0, "info", "Адрес электронной почты"))

    # --- уровень анализатора: карта в тексте
    score = tres.score
    extra_floor = 0
    money_cues = cats & {"money", "money_request", "urgency", "family", "authority", "secrecy", "threat"}
    if ents.cards:
        if money_cues & {"money", "money_request"} or len(money_cues) >= 2:
            extra_floor = 62
            findings.append(Finding("card_in_text", "bad", "Банковская карта", "В тексте указан номер карты вместе с просьбой о деньгах", [ "•••• " + c.info["last4"] for c in ents.cards],
                                    20, "Классическая схема: просят перевести деньги на конкретную карту.", "rule"))
        else:
            findings.append(Finding("card_in_text", "warn", "Банковская карта", "В тексте есть номер банковской карты", ["•••• " + c.info["last4"] for c in ents.cards],
                                    5, "Не публикуйте и не пересылайте номера карт без необходимости.", "rule"))
    score = max(score, extra_floor)

    # --- разбор оценки
    steps = []
    steps.append({"label": "Слова-маркеры (правила)", "value": "%d %%" % fu.get("rules", 0),
                  "note": ("найдено категорий: %d" % len(cats)) if cats else "маркеров не найдено"})
    if nn is not None:
        steps.append({"label": "Нейросеть по тексту", "value": "%d %%" % round(nn * 100), "note": "локальная модель"})
    steps.append({"label": "Смешение 50/50", "value": str(fu.get("blend")), "note": "среднее правил и нейросети"})
    if fu.get("floor", 0) > fu.get("blend", 0):
        steps.append({"label": "Опасная комбинация признаков", "value": "минимум %d" % fu["floor"], "note": "несколько признаков вместе сильнее, чем по отдельности"})
    if worst_url >= 30:
        steps.append({"label": "Подозрительная ссылка в тексте", "value": "минимум %d" % (70 if worst_url >= 60 else 45), "note": "по результату проверки ссылки"})
    if worst_phone >= 60:
        steps.append({"label": "Подозрительный номер в тексте", "value": "минимум 60", "note": "по результату проверки номера"})
    if extra_floor:
        steps.append({"label": "Номер карты + просьба о деньгах", "value": "минимум %d" % extra_floor, "note": "типичная схема перевода на карту мошенника"})
    if fu.get("otp_notice"):
        steps.append({"label": "Обычное SMS с кодом", "value": "не выше 15", "note": "это уведомление, а не просьба назвать код"})
    steps.append({"label": "Итог", "value": "%d %%" % score, "note": ""})
    steps[-1]["note"] = TITLES["text"][level_for(score)]

    # --- уверенность
    conf, notes = 2, []
    n = len(text.strip())
    short = n < 30
    if short:
        conf = 0
        notes.append("текст очень короткий (%d симв.): мало контекста" % n)
    elif n < 80:
        conf = min(conf, 1)
        notes.append("короткий текст")
    if nn is None:
        conf = min(conf, 1)
        notes.append("модель нейросети не найдена")
    elif abs(fu.get("rules", 0) - nn * 100) > 40:
        conf = min(conf, 1)
        notes.append("правила и нейросеть заметно расходятся")
    if len(cats) >= 3:
        conf = 2 if not short else conf
        notes.append("совпало несколько независимых признаков")
    if worst_url >= 60 or ents.cards and extra_floor:
        conf = max(conf, 1)
        notes.append("есть подтверждающие объекты (ссылка/карта)")

    level = level_for(score)
    names = [text_analyzer.MARKERS[c][0].lower() for c, _ in sorted(ids.items(), key=lambda kv: -text_analyzer.MARKERS[kv[0]][1])][:3]
    if fu.get("otp_notice"):
        summary = "Похоже на обычное сообщение с одноразовым кодом. Никому не называйте этот код."
    elif level == "danger":
        summary = "Сообщение похоже на мошенничество" + (": " + ", ".join(names) + "." if names else ".")
    elif level == "warn":
        summary = "Есть признаки, на которые стоит обратить внимание" + (": " + ", ".join(names) + "." if names else ".")
    else:
        summary = "Явных признаков обмана не найдено."
        if short:
            summary += " Но текст слишком короткий для надёжной оценки — добавьте контекст: кто написал и откуда пришло."

    # --- действия
    actions = []
    if level != "ok":
        for cat in ("money_request", "money", "credentials", "install", "authority", "family", "link_push"):
            if cat in cats and ACTIONS_BY_CATEGORY[cat] not in actions:
                actions.append(ACTIONS_BY_CATEGORY[cat])
        if ents.cards and not (cats & {"money", "money_request"}):
            actions.append("Не пересылайте номер карты и не фотографируйте её обратную сторону с кодом CVV/CVC.")
    for a in text_analyzer.ADVICE[level]:
        if "по ссылке" in a and not ents.urls:
            continue                       # совет про ссылки не нужен, если ссылок в тексте нет
        if a not in actions:
            actions.append(a)

    hl = [[s, e, c] for (s, e, c) in tres.extra.get("spans", [])]
    return Report("text", masked[:500], score, level, TITLES["text"][level], summary, _confidence_name(conf), notes, steps, findings,
                  entity_reports, actions[:7], _limitations("text", bool(ents.urls), bool(ents.phones), meta, short), hl, meta)


# ---------------------------------------------------------------- точка входа
def analyze(raw, language="ru"):
    started = time.time()
    text = (raw or "").strip()
    if not text:
        return _empty(text, started, language)
    mode = _detect_mode(text)
    if mode == "url":
        rep = _analyze_url_mode(text, started, language)
    elif mode == "phone":
        rep = _analyze_phone_mode(text, started, language)
    else:
        rep = _analyze_text_mode(text, started, language)
    rep.meta["duration_ms"] = int((time.time() - started) * 1000)
    return rep
