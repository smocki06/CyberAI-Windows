# -*- coding: utf-8 -*-
"""Анализ текста (SMS, письма, сообщения): слова-маркеры + нейросеть + проверка найденных ссылок и номеров."""
from __future__ import annotations

import re
import zlib

from . import models
from .result import make_result
from . import url_checker, phone_checker

HASH_DIM = 1024
N_DENSE = 6
N_FEATURES = HASH_DIM + N_DENSE
MODEL_NAME = "text_model"

# категория: (название, вес, [регулярные выражения])
MARKERS = {
    "urgency": ("Давление срочностью", 15, [
        r"\bсрочн\w*", r"\bнемедленн\w*", r"\bсегодня же\b", r"\bбыстро\b", r"\bв течение \d+ (?:час|мин|суток|дн)\w*",
        r"\bв течение суток\b", r"\bпоследн\w+ (?:шанс|предупреждени)\w*", r"\bне откладывайте\b",
        r"\burgent(?:ly)?\b", r"\bimmediately\b", r"\bwithin \d+ hours\b", r"\bact now\b", r"\bfinal notice\b", r"\bexpires?\b",
    ]),
    "threat": ("Угрозы и блокировка", 20, [
        r"\bзаблокир\w*", r"\bблокировк\w*", r"\bзаморо\w*", r"\bарест\w*", r"\bвзлом\w*",
        r"\bподозрительн\w+ (?:операц|активност|вход)\w*", r"\bнесанкционирован\w*", r"\bуголовн\w*",
        r"\bзадолженност\w*", r"\bбудет (?:удал|отключ|закрыт)\w*",
        r"\bsuspended\b", r"\blocked\b", r"\bunauthori[sz]ed\b", r"\blegal action\b", r"\baccount (?:will be )?(?:closed|closure)\b",
    ]),
    "credentials": ("Запрос конфиденциальных данных", 30, [
        r"\bпарол\w*", r"\bкод\w* из (?:смс|sms|сообщени\w*|пуш\w*)", r"\bcv[vc]\b", r"\bпин-?код\w*", r"\bpin\b",
        r"\bномер\w* (?:вашей )?карты\b", r"\bданные (?:вашей )?карты\b", r"\bодноразов\w+ код\w*",
        r"\bсрок действия карты\b", r"\blogin and password\b",
        r"\bverify your (?:account|identity)\b", r"\bconfirm your (?:password|account|identity)\b",
        r"\benter your (?:password|card)\b", r"\bsecurity code\b", r"\bone-time (?:code|password)\b", r"\botp\b",
    ]),
    "authority": ("Ссылка на авторитет (банк, полиция, госорганы)", 15, [
        r"\bслужб\w+ безопасности\b", r"\bсотрудник\w* (?:банка|полиции|центробанка)\b", r"\bследственн\w*",
        r"\bцентробанк\w*", r"\bцб рф\b", r"\bполици\w*", r"\bналогов\w+ служб\w*", r"\bгосуслуг\w*",
        r"\bsecurity team\b", r"\bsupport team\b", r"\birs\b", r"\bcustoms\b",
    ]),
    "reward": ("Обещание выгоды, приза, выплаты", 20, [
        r"\bвыигр\w*", r"\bприз\w*", r"\bподарок\b", r"\bбонус\w*", r"\bкомпенсац\w*", r"\bвыплат\w*",
        r"\bвозврат\w* (?:средств|налог\w*)", r"\bбесплатно\b", r"\bкэшбэк\w*",
        r"\byou(?:'ve| have) won\b", r"\bcongratulations\b", r"\bwinner\b", r"\bclaim your\b", r"\bgift card\w*", r"\brefund\b",
    ]),
    "link_push": ("Призыв перейти по ссылке", 12, [
        r"\b(?:перейдите|пройдите|перейти|пройти) по ссылке\b", r"\bнажмите (?:на ссылку|здесь|на кнопку)\b",
        r"\bпо ссылке\b", r"\bclick (?:here|the link|below)\b", r"\bfollow the link\b", r"\b(?:open|tap) the link\b",
    ]),
    "secrecy": ("Просьба молчать и никому не говорить", 20, [
        r"\bникому не (?:сообщайте|говорите|передавайте|рассказывайте)\b", r"\bне (?:сообщайте|рассказывайте) никому\b",
        r"\bконфиденциальн\w*", r"\bне говорите (?:никому|об этом)\b",
        r"\bdo not (?:share|tell)\b", r"\bkeep this (?:a )?secret\b", r"\bconfidential\b",
    ]),
    "money": ("Просьба перевести деньги или оплатить комиссию", 25, [
        r"\bпереведите\b", r"\bбезопасн\w+ счет\w*", r"\bна (?:указанный|наш|защищенный) счет\b",
        r"\bоплатите (?:комисси|пошлин|доставк|штраф|страховк)\w*", r"\bкомисси\w+ за (?:вывод|получение)\b",
        r"\bбиткоин\w*|\bbitcoin\b|\busdt\b|\bкрипто\w*", r"\bwire transfer\b", r"\bwestern union\b", r"\bgift cards?\b",
        r"\bpay (?:the )?(?:customs )?fee\b", r"\bsend (?:me )?(?:money|bitcoin)\b", r"\bgift cards\b",
    ]),
    "money_request": ("Просьба о деньгах или переводе", 25, [
        r"\b(?:скинь|скиньте|кинь|киньте|переведи|переведите|перекинь|закинь|отправь|отправьте|пришли|пришлите)\w*(?:\s+\S+){0,3}?\s+\d[\d\s.,]*\s*(?:руб\w*|р\b|₽|тыс\w*|т\.?р\b|к\b|долл\w*|\$|€|usd|eur|грн|тенге|тг)",
        r"\bsend\s+(?:me|us)\s+(?:\$|€)?\s?\d[\d,.]*",
        r"\b\d[\d\s.,]*\s*(?:руб\w*|₽)\s+(?:на|мне|нам)\s+(?:карту|счет|номер|телефон)",
        r"\bна (?:карту|счет|номер)\s*\d",
    ]),
    "invest": ("Инвестиционная приманка", 20, [
        r"\bгарантированн\w+ доход\w*", r"\bпассивн\w+ доход\w*", r"\bбыстр\w+ заработ\w*",
        r"\bдоход от \d+", r"\bбез опыта\b", r"\bx2\b", r"\bудво\w+",
        r"\bguaranteed returns?\b", r"\bmake money fast\b", r"\bdouble your\b",
    ]),
    "install": ("Просьба установить программу / удалённый доступ", 25, [
        r"\bустановите (?:приложение|программу)\b", r"\bскачайте (?:приложение|файл|программу)\b",
        r"\banydesk\b", r"\bteamviewer\b", r"\brustdesk\b", r"\.apk\b", r"\bудал[её]нн\w+ доступ\w*",
        r"\binstall the app\b", r"\bdownload (?:the )?attached\b",
    ]),
    "family": ("Просьба о деньгах «от знакомого»", 25, [
        r"\bу меня новый номер\b", r"\bпопал\w* в (?:аварию|беду|дтп)\b", r"\bскинь(?:те)? деньги\b",
        r"\bотправь(?:те)? деньги\b", r"\bнужны деньги\b", r"\bi lost my phone\b", r"\bnew number\b",
    ]),
}

_COMPILED = {k: [re.compile(p, re.I) for p in v[2]] for k, v in MARKERS.items()}

URL_RE = re.compile(
    r"(?i)\b(?:https?://|www\.)[^\s<>\"')]+"
    r"|\b[a-z0-9][a-z0-9\-]*(?:\.[a-z0-9\-]+)*\.(?:com|ru|net|org|info|xyz|top|click|link|su|me|ly|cc|io|co|tk|ml|ga|cf|gq|icu|biz|online|site|shop|store|app|pw|ws|club|live|vip|bid|work|ua|by|kz)\b(?:/[^\s<>\"')]*)?"
)
PHONE_RE = re.compile(r"(?<![\w])\+?\d[\d\s\-().]{8,17}\d(?![\w])")
OTP_RE = re.compile(r"(?:код|пароль|code)\D{0,25}\d{4,8}", re.I)
OTP_WARN = re.compile(r"не (?:сообщайте|передавайте|говорите|сообщать)|do not share|don't share", re.I)
REQUEST_VERBS = re.compile(r"назов\w+|продиктуй\w*|сообщите (?:мне|нам|оператору)|отправь\w*|пришл\w+|введите|подтвердите|tell me|send me", re.I)


# ---------------------------------------------------------------- признаки для нейросети
_TOKEN_RE = re.compile(r"[a-zа-я0-9]+")


def _tokens(text):
    t = text.lower().replace("ё", "е")
    out = []
    for w in _TOKEN_RE.findall(t):
        if w.isdigit():
            w = "<code>" if 4 <= len(w) <= 8 else "<n>"
        elif len(w) > 5:
            w = w[:5]
        out.append(w)
    return out


def text_features(text):
    toks = _tokens(text)
    grams = toks + [a + "_" + b for a, b in zip(toks, toks[1:])]
    f = {}
    for g in set(grams):
        f[zlib.crc32(g.encode("utf-8")) % HASH_DIM] = 1.0
    n = max(1, len(text))
    letters = [c for c in text if c.isalpha()]
    has_url = 1.0 if URL_RE.search(text) else 0.0
    has_phone = 1.0 if PHONE_RE.search(text) else 0.0
    f[HASH_DIM + 0] = has_url
    f[HASH_DIM + 1] = has_phone
    f[HASH_DIM + 2] = sum(c.isdigit() for c in text) / n
    f[HASH_DIM + 3] = min(text.count("!") / 3, 1.0)
    f[HASH_DIM + 4] = (sum(c.isupper() for c in letters) / len(letters)) if letters else 0.0
    f[HASH_DIM + 5] = min(len(text) / 400, 1.0)
    return {k: v for k, v in f.items() if v}


# ---------------------------------------------------------------- анализ
def find_markers(text):
    norm = text.replace("ё", "е").replace("Ё", "Е")
    found = {}
    spans = []
    for cat, patterns in _COMPILED.items():
        for rx in patterns:
            for m in rx.finditer(norm):
                found.setdefault(cat, set()).add(text[m.start():m.end()].lower())
                spans.append((m.start(), m.end(), cat))
    return found, spans


def extract_urls(text):
    urls = []
    for m in URL_RE.finditer(text):
        u = m.group(0).rstrip(".,;:!?")
        if u not in urls:
            urls.append(u)
    return urls


def extract_phones(text):
    phones = []
    for m in PHONE_RE.finditer(text):
        raw = m.group(0).strip()
        digits = re.sub(r"\D", "", raw)
        if 10 <= len(digits) <= 15 and raw not in phones:
            phones.append(raw)
    return phones


ADVICE = {
    "danger": [
        "Не переходите по ссылкам, не звоните по номерам из сообщения и не называйте никому коды из SMS.",
        "Банк и госорганы не просят пароли, коды и «безопасные счета». Если сомневаетесь — позвоните сами по номеру с карты или официального сайта.",
        "Если уже что-то сообщили или перевели — сразу звоните в банк и меняйте пароли.",
    ],
    "warn": [
        "Не спешите: мошенники давят срочностью. Проверьте информацию через официальный сайт или приложение.",
        "Не переходите по ссылке из сообщения — откройте сервис вручную.",
    ],
    "ok": ["Если сообщение пришло неожиданно, всё равно перепроверьте отправителя другим способом."],
}


def analyze_text(raw):
    text = (raw or "").strip()
    if len(text) < 3:
        r = make_result("text", text, 0, [["info", "Введите или вставьте текст сообщения для анализа."]])
        r.level, r.title = "info", "Нет текста для анализа"
        return r

    found, spans = find_markers(text)
    urls = extract_urls(text)
    phones = extract_phones(text)

    rule = 0
    reasons = []
    for cat, words in found.items():
        name, weight, _ = MARKERS[cat]
        bonus = min(5, 2 * (len(words) - 1))
        rule += weight + bonus
        shown = ", ".join("«%s»" % w for w in sorted(words)[:4])
        sev = "bad" if weight >= 25 else "warn"
        reasons.append([sev, "%s: %s" % (name, shown)])
    rule = min(rule, 100)

    # комбинации, типичные для мошенничества
    cats = set(found)
    floor = 0
    if "credentials" in cats and cats & {"urgency", "threat", "link_push", "authority"}:
        floor = max(floor, 65)
    if "secrecy" in cats and cats & {"money", "authority", "credentials"}:
        floor = max(floor, 65)
    if "family" in cats and "money" in cats:
        floor = max(floor, 60)
    if "money_request" in cats:
        if cats & {"family", "authority", "secrecy", "threat"}:
            floor = max(floor, 62)
        elif "urgency" in cats:
            floor = max(floor, 45)
    if "install" in cats and cats & {"authority", "threat", "urgency"}:
        floor = max(floor, 65)

    # ссылки
    worst_url = 0
    for u in urls[:8]:
        ur = url_checker.analyze_url(u)
        if ur.level == "info":
            continue
        worst_url = max(worst_url, ur.score)
        sev = {"ok": "good", "warn": "warn", "danger": "bad"}[ur.level]
        reasons.append([sev, "Ссылка %s — %s (риск %d %%)" % (u[:60], ur.title.lower(), ur.score)])
    # телефоны
    worst_phone = 0
    for p in phones[:5]:
        pr = phone_checker.analyze_phone(p)
        if pr.level == "info":
            continue
        worst_phone = max(worst_phone, pr.score)
        if pr.score >= 30:
            reasons.append(["warn" if pr.level == "warn" else "bad", "Номер %s — %s (риск %d %%)" % (p.strip(), pr.title.lower(), pr.score)])

    model = models.get(MODEL_NAME, N_FEATURES)
    nn_p = model.predict(text_features(text)) if model else None
    score = rule if nn_p is None else 0.5 * rule + 0.5 * nn_p * 100
    blend = score
    score = max(score, floor)
    if worst_url >= 60:
        score = max(score, 70)
    elif worst_url >= 30:
        score = max(score, 45)
    if worst_phone >= 60:
        score = max(score, 60)

    # обычное SMS с одноразовым кодом — не фишинг, пока не просят этот код назвать
    otp_notice = bool(OTP_RE.search(text) and OTP_WARN.search(text) and not REQUEST_VERBS.search(text) and not urls and len(text) < 220)
    if otp_notice:
        score = min(score, 15)
        reasons = [["good", "Похоже на обычное сообщение с одноразовым кодом. Никому не называйте этот код, даже «сотрудникам банка»."]]

    if nn_p is not None:
        reasons.append(["info", "Нейросеть оценила вероятность мошенничества по тексту: %d%%" % round(nn_p * 100)])
    else:
        reasons.append(["info", "Модель нейросети не найдена — использованы только слова-маркеры (запустите train_model.py)"])
    if not any(sev in ("bad", "warn") for sev, _ in reasons) and not otp_notice:
        reasons.insert(0, ["good", "Слов-маркеров мошенничества не найдено"])

    res = make_result("text", text[:300], score, reasons, None, {
        "spans": spans if not otp_notice else [], "urls": urls, "phones": phones,
        "nn": None if nn_p is None else round(nn_p, 3), "rules": rule,
        "markers": {MARKERS[c][0]: sorted(w) for c, w in found.items()},
        "marker_ids": {c: sorted(w) for c, w in found.items()},
        "fusion": {"rules": rule, "nn": None if nn_p is None else round(nn_p, 3), "blend": round(blend),
                   "floor": floor, "worst_url": worst_url, "worst_phone": worst_phone, "otp_notice": otp_notice},
        "note": "Оценка помогает заметить признаки обмана, но не заменяет здравый смысл.",
    })
    res.extra["fusion"]["final"] = res.score
    res.advice = ADVICE[res.level]
    return res
