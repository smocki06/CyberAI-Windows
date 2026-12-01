# -*- coding: utf-8 -*-
"""Проверка ссылок: правила + нейросеть. Сайт НЕ открывается, всё считается локально."""
from __future__ import annotations

import ipaddress
import math
import re
import unicodedata
from urllib.parse import urlsplit, unquote

from . import blacklist, models
from .knowledge import (
    BRANDS, OFFICIAL, TRUSTED, USER_CONTENT_HOSTS, SUSPICIOUS_TLDS, SHORTENERS,
    TWO_LEVEL_SUFFIXES, URL_KEYWORDS, RISKY_EXTENSIONS, CONFUSABLES,
)
from .result import make_result

N_FEATURES = 22
MODEL_NAME = "url_model"


# ---------------------------------------------------------------- вспомогательное
def levenshtein(a, b):
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def entropy(s):
    if not s:
        return 0.0
    n = len(s)
    return -sum((s.count(c) / n) * math.log2(s.count(c) / n) for c in set(s))


def registered_domain(host):
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    if ".".join(parts[-2:]) in TWO_LEVEL_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def is_ip(host):
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def decode_host(host):
    out = []
    for lab in host.split("."):
        if lab.startswith("xn--"):
            try:
                out.append(lab.encode("ascii").decode("idna"))
                continue
            except Exception:
                pass
        out.append(lab)
    return ".".join(out)


def scripts_in(text):
    found = set()
    for ch in text:
        if ch.isalpha():
            found.add(unicodedata.name(ch, "X").split(" ")[0])
    return found


def fold(text):
    return "".join(CONFUSABLES.get(c, c) for c in text)


def brand_matches(token, label_or_text):
    if len(token) >= 5:
        return token in label_or_text
    return token in re.split(r"[^a-z0-9]+", label_or_text)


# ---------------------------------------------------------------- сигналы
def extract_signals(raw):
    """Возвращает словарь признаков ссылки или None, если это не похоже на ссылку."""
    url = raw.strip().strip("<>\"' ")
    if not url or " " in url:
        return None
    had_scheme = bool(re.match(r"^[a-z][a-z0-9+.\-]*://", url, re.I))
    work = url if had_scheme else "http://" + url
    try:
        parts = urlsplit(work)
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return None
    if not host or ("." not in host and not is_ip(host)):
        return None

    decoded = decode_host(host)
    path = unquote(parts.path or "")
    query = parts.query or ""
    tail = (path + "?" + query).lower()
    ip_host = is_ip(host)
    obf_ip = (not ip_host) and (bool(re.fullmatch(r"\d{6,12}", host)) or bool(re.match(r"0x[0-9a-f]+", host)))

    reg = registered_domain(host)
    labels = host.split(".")
    reg_labels = reg.split(".")
    sld = reg_labels[0] if not ip_host else ""
    tld = labels[-1] if not ip_host else ""
    sub_part = ".".join(labels[: len(labels) - len(reg_labels)]) if not ip_host else ""
    sub_depth = max(0, len(labels) - len(reg_labels)) if not ip_host else 0

    scripts = scripts_in(decoded.replace(".", "").replace("-", ""))
    mixed = len(scripts) > 1
    non_ascii = any(ord(c) > 127 for c in decoded)
    punycode = "xn--" in host

    official = reg in OFFICIAL
    trusted = reg in TRUSTED
    user_content = any(host == h or host.endswith("." + h) for h in USER_CONTENT_HOSTS)

    # --- бренды
    brand = None
    brand_where = None
    folded_reg = fold(registered_domain(decoded))
    homoglyph = (folded_reg != registered_domain(decoded)) and (folded_reg in OFFICIAL) and not official
    if not official and not ip_host:
        for token in BRANDS:
            if brand_matches(token, fold(sld)) :
                brand, brand_where = token, "domain"
                break
        if not brand:
            for token in BRANDS:
                if sub_part and brand_matches(token, fold(sub_part)):
                    brand, brand_where = token, "subdomain"
                    break
        if not brand:
            for token in BRANDS:
                if len(token) >= 5 and token in tail:
                    brand, brand_where = token, "path"
                    break

    # --- опечатки в названии бренда
    typo = None
    if not official and not ip_host and not brand_where == "domain":
        pieces = [fold(sld)] + fold(sld).split("-")
        leet = fold(sld).replace("0", "o").replace("1", "l").replace("3", "e").replace("5", "s").replace("rn", "m").replace("vv", "w")
        for token in BRANDS:
            if len(token) < 5:
                continue
            if leet == token and fold(sld) != token:
                typo = token
                break
            limit = 1 if len(token) < 9 else 2
            for p in pieces:
                if p and p != token and abs(len(p) - len(token)) <= limit and levenshtein(p, token) <= limit:
                    typo = token
                    break
            if typo:
                break

    kw = sum(1 for k in URL_KEYWORDS if k in (host + tail))
    host_wo_dots = host.replace(".", "")
    digit_ratio = (sum(c.isdigit() for c in host_wo_dots) / len(host_wo_dots)) if host_wo_dots and not ip_host else 0.0
    ent = entropy(sld) if len(sld) >= 6 else 0.0

    return {
        "url": url, "host": host, "decoded": decoded, "reg": reg, "sld": sld,
        "len": len(url), "dots": host.count("."), "hyphens": host.count("-"),
        "digit_ratio": digit_ratio, "has_at": int("@" in parts.netloc),
        "is_ip": int(ip_host), "obf_ip": int(obf_ip),
        "is_http": int(had_scheme and parts.scheme == "http"),
        "scheme": parts.scheme.lower() if had_scheme else "",
        "sub_depth": sub_depth, "bad_tld": int(tld in SUSPICIOUS_TLDS),
        "kw": kw, "punycode": int(punycode), "non_ascii": int(non_ascii), "mixed_script": int(mixed),
        "entropy": ent, "brand": brand, "brand_where": brand_where, "typo": typo, "homoglyph": int(homoglyph),
        "shortener": int(host in SHORTENERS or reg in SHORTENERS),
        "path_len": len(path), "query_len": len(query),
        "odd_port": int(port is not None and port not in (80, 443)),
        "pct": len(re.findall(r"%[0-9a-fA-F]{2}", parts.path + "?" + query)),
        "exec_ext": int(any(path.lower().endswith(e) for e in RISKY_EXTENSIONS)),
        "user_content": int(user_content), "official": official, "trusted": trusted,
    }


def to_features(s):
    f = {}

    def put(i, v):
        if v:
            f[i] = float(v)

    put(0, min(s["len"] / 120, 1))
    put(1, min(s["dots"] / 5, 1))
    put(2, min(s["hyphens"] / 4, 1))
    put(3, s["digit_ratio"])
    put(4, s["has_at"])
    put(5, s["is_ip"] or s["obf_ip"])
    put(6, s["is_http"])
    put(7, min(s["sub_depth"] / 4, 1))
    put(8, s["bad_tld"])
    put(9, min(s["kw"] / 3, 1))
    put(10, s["punycode"])
    put(11, min(s["entropy"] / 4.0, 1))
    put(12, {"domain": 1.0, "subdomain": 1.0, "path": 0.5}.get(s["brand_where"], 0))
    put(13, s["shortener"])
    put(14, min(s["path_len"] / 80, 1))
    put(15, min(s["query_len"] / 80, 1))
    put(16, s["odd_port"])
    put(17, min(s["pct"] / 5, 1))
    put(18, int(bool(s["typo"]) or bool(s["homoglyph"])))
    put(19, s["mixed_script"])
    put(20, s["exec_ext"])
    put(21, s["user_content"])
    return f


# ---------------------------------------------------------------- правила
def rule_score(s):
    pts = 0
    reasons = []
    hard = False

    def add(points, sev, text, is_hard=False):
        nonlocal pts, hard
        pts += points
        reasons.append([sev, text])
        hard = hard or is_hard

    if s["is_ip"]:
        add(35, "bad", "Вместо названия сайта указан IP-адрес — так обычно прячут фишинговые страницы", True)
    if s["obf_ip"]:
        add(35, "bad", "Адрес записан числом, которое скрывает IP — типичный приём обмана", True)
    if s["has_at"]:
        add(30, "bad", "В ссылке есть символ «@»: всё до него браузер игнорирует, настоящий сайт — после него", True)
    if s["homoglyph"]:
        add(50, "bad", "Домен подделывает официальный с помощью похожих букв (например, кириллица вместо латиницы)", True)
    elif s["mixed_script"]:
        add(35, "bad", "В названии домена смешаны разные алфавиты — возможна подмена букв", True)
    elif s["punycode"]:
        add(10, "warn", "Домен записан в «punycode» (xn--): проверьте, не маскируется ли он под другой сайт")
    elif s["non_ascii"]:
        add(8, "warn", "Домен содержит не-латинские символы — убедитесь, что это нужный вам сайт")
    if s["typo"]:
        add(45, "bad", "Название домена похоже на «%s», но написано с отличиями — признак подделки" % s["typo"], True)
    if s["brand"] and s["brand_where"] in ("domain", "subdomain"):
        where = "в названии домена" if s["brand_where"] == "domain" else "в поддомене"
        add(40, "bad", "Название «%s» используется %s чужого сайта (%s) — это не официальный домен" % (s["brand"], where, s["reg"]), True)
    elif s["brand"] and s["brand_where"] == "path":
        add(20, "warn", "В пути ссылки упоминается «%s», но сайт (%s) не является официальным" % (s["brand"], s["reg"]))
    if s["shortener"]:
        add(20, "warn", "Сокращённая ссылка: куда она ведёт, заранее не видно")
    if s["bad_tld"]:
        add(15, "warn", "Доменная зона «.%s» часто используется для одноразовых и фишинговых сайтов" % s["host"].split(".")[-1])
    if s["is_http"]:
        add(8, "warn", "Соединение без шифрования (http) — вводить пароли и данные карты на таком сайте нельзя")
    if s["sub_depth"] >= 4:
        add(15, "warn", "Очень много поддоменов (%d) — так прячут настоящий адрес" % s["sub_depth"])
    elif s["sub_depth"] == 3:
        add(10, "warn", "Много поддоменов в адресе")
    if s["hyphens"] >= 3:
        add(12, "warn", "Много дефисов в названии домена")
    elif s["hyphens"] == 2:
        add(6, "warn", "Несколько дефисов в названии домена")
    if s["len"] > 120:
        add(12, "warn", "Очень длинная ссылка (%d символов)" % s["len"])
    elif s["len"] > 75:
        add(8, "warn", "Длинная ссылка (%d символов)" % s["len"])
    if s["kw"] >= 3:
        add(22, "warn", "Много «приманочных» слов в адресе (login, verify, secure, bonus…)")
    elif s["kw"] == 2:
        add(16, "warn", "В адресе есть «приманочные» слова (login, verify, secure, bonus…)")
    elif s["kw"] == 1:
        add(8, "info", "В адресе есть слово из типичных для фишинга (login, verify, secure…)")
    if s["odd_port"]:
        add(8, "warn", "Нестандартный порт в адресе")
    if s["pct"] >= 4:
        add(8, "warn", "Много закодированных символов (%%xx) — возможно, адрес маскируется")
    if s["digit_ratio"] > 0.3:
        add(8, "warn", "В названии домена много цифр")
    if len(s["sld"]) >= 12 and s["entropy"] > 3.6:
        add(10, "warn", "Название домена выглядит случайным набором символов")
    if s["exec_ext"]:
        add(20, "bad", "Ссылка ведёт на исполняемый файл или установщик — не скачивайте и не запускайте его")
    if s["user_content"]:
        add(15, "warn", "Страница размещена на бесплатном хостинге или конструкторе — на них часто выкладывают чужие формы и фишинговые страницы")
    return min(pts, 100), reasons, hard


ADVICE = {
    "danger": [
        "Не открывайте ссылку и не вводите на ней логины, пароли, коды из SMS и данные карты.",
        "Если уже перешли и что-то ввели — срочно смените пароль, а при вводе данных карты позвоните в банк по номеру с обратной стороны карты.",
        "Сообщите о ссылке в поддержку сервиса, под который она маскируется.",
    ],
    "warn": [
        "Не вводите личные данные, пока не убедитесь, что сайт настоящий.",
        "Откройте нужный сайт вручную: через поиск или свою закладку, а не по ссылке из сообщения.",
    ],
    "ok": [
        "Помните: проверка оценивает только вид адреса. Переходите по ссылке, только если вы её ожидали.",
    ],
}


def analyze_url(raw):
    raw = (raw or "").strip()
    if re.match(r"^(javascript|data|vbscript):", raw, re.I):
        return make_result(
            "url", raw[:200], 95,
            [["bad", "Это не обычная ссылка, а встроенный скрипт или данные — такие «ссылки» используют для атак"]],
            ADVICE["danger"], {"normalized": raw[:200]},
        )
    s = extract_signals(raw)
    if s is None:
        r = make_result("url", raw[:200], 0, [["info", "Это не похоже на ссылку. Пример: https://example.com/page"]])
        r.level, r.title = "info", "Не удалось распознать ссылку"
        return r

    rules, reasons, hard = rule_score(s)
    model = models.get(MODEL_NAME, N_FEATURES)
    nn_p = model.predict(to_features(s)) if model else None
    score = rules if nn_p is None else 0.5 * rules + 0.5 * nn_p * 100
    blend = score
    blacklisted = False
    capped = False

    if hard:
        score = max(score, 65)
    if blacklist.is_domain_listed(s["host"]):
        score = 100
        reasons.insert(0, ["bad", "Домен есть в вашем чёрном списке"])
        blacklisted = True
    elif s["trusted"] and not (s["has_at"] or s["is_ip"] or s["mixed_script"] or s["homoglyph"] or s["user_content"]):
        score = min(score, 10)
        capped = True
        reasons.append(["good", "Домен %s принадлежит известному сервису" % s["reg"]])

    if nn_p is not None:
        reasons.append(["info", "Нейросеть оценила вероятность фишинга по виду адреса: %d%%" % round(nn_p * 100)])
    else:
        reasons.append(["info", "Модель нейросети не найдена — использованы только правила (запустите train_model.py)"])
    if not any(sev in ("bad", "warn") for sev, _ in reasons):
        reasons.insert(0, ["good", "Явных признаков фишинга в адресе не обнаружено"])

    res = make_result("url", s["url"], score, reasons, None, {
        "host": s["host"], "normalized": s["url"], "nn": None if nn_p is None else round(nn_p, 3),
        "fusion": {"rules": rules, "nn": None if nn_p is None else round(nn_p, 3), "blend": round(blend),
                   "hard": bool(hard), "blacklisted": blacklisted, "trusted_cap": capped},
        "rules": rules, "note": "Сайт не открывался: оценка основана только на виде адреса и не является гарантией.",
    })
    res.advice = ADVICE[res.level]
    return res
