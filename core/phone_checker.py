# -*- coding: utf-8 -*-
"""Локальная проверка формата телефонных номеров.

Проверка использует официальные метаданные плана нумерации через
python-phonenumbers. Она не определяет владельца номера и не проверяет
жалобы пользователей или факт мошенничества.
"""
from __future__ import annotations

import re

try:
    import phonenumbers
    from phonenumbers import NumberParseException, PhoneNumberFormat, PhoneNumberType
except ImportError:  # Покажем понятную ошибку, если зависимости ещё не установлены.
    phonenumbers = None
    NumberParseException = Exception

from . import blacklist
from .knowledge import COUNTRIES
from .result import make_result


def _tr(language, ru, en):
    return en if language == "en" else ru


def normalize(raw, default_region="RU"):
    """Вернёт (номер E.164 без плюса или None, подсказку)."""
    if phonenumbers is None:
        return None, "missing-library"

    value = (raw or "").strip()
    if not value:
        return None, "empty"

    # Не пытаемся угадывать номер по произвольному тексту.
    cleaned = re.sub(r"[\s().-]", "", value)
    if not re.fullmatch(r"[+0-9\s().-]+", value):
        return None, "invalid-characters"

    try:
        parsed = phonenumbers.parse(value, default_region)
    except NumberParseException:
        return None, "parse-error"

    if not phonenumbers.is_possible_number(parsed):
        return None, "impossible"

    return str(parsed.country_code) + str(parsed.national_number), ""


def _region_name(region, language):
    names = {
        "RU": ("Россия", "Russia"), "KZ": ("Казахстан", "Kazakhstan"),
        "US": ("США", "United States"), "CA": ("Канада", "Canada"),
        "GB": ("Великобритания", "United Kingdom"), "DE": ("Германия", "Germany"),
        "FR": ("Франция", "France"), "FI": ("Финляндия", "Finland"),
        "NL": ("Нидерланды", "Netherlands"), "UA": ("Украина", "Ukraine"),
        "BY": ("Беларусь", "Belarus"), "PL": ("Польша", "Poland"),
        "ES": ("Испания", "Spain"), "IT": ("Италия", "Italy"),
        "TR": ("Турция", "Turkey"), "IN": ("Индия", "India"),
        "AU": ("Австралия", "Australia"), "JP": ("Япония", "Japan"),
    }
    if not region or region == "001":
        return _tr(language, "не определён", "unknown")
    ru, en = names.get(region, (region, region))
    return en if language == "en" else ru


def _number_type(number, language):
    kind = phonenumbers.number_type(number)
    labels = {
        PhoneNumberType.MOBILE: ("Мобильный", "Mobile"),
        PhoneNumberType.FIXED_LINE: ("Стационарный", "Landline"),
        PhoneNumberType.FIXED_LINE_OR_MOBILE: ("Стационарный или мобильный", "Landline or mobile"),
        PhoneNumberType.TOLL_FREE: ("Бесплатный", "Toll-free"),
        PhoneNumberType.PREMIUM_RATE: ("Платный", "Premium-rate"),
        PhoneNumberType.SHARED_COST: ("Разделяемая оплата", "Shared cost"),
        PhoneNumberType.VOIP: ("VoIP", "VoIP"),
        PhoneNumberType.PERSONAL_NUMBER: ("Персональный", "Personal number"),
        PhoneNumberType.PAGER: ("Пейджер", "Pager"),
        PhoneNumberType.UAN: ("Корпоративный", "Corporate"),
        PhoneNumberType.VOICEMAIL: ("Голосовая почта", "Voicemail"),
    }
    ru, en = labels.get(kind, ("Неизвестный", "Unknown"))
    return (en if language == "en" else ru), kind


def analyze_phone(raw, language="ru", default_region="RU"):
    """Проверяет формат и свойства номера; риск не трактуется как репутация."""
    value = (raw or "").strip()
    if not value:
        result = make_result("phone", value, 0, [["info", _tr(
            language, "Введите номер телефона, например +7 912 345-67-89",
            "Enter a phone number, for example +1 202 555 0147")]])
        result.level = "info"
        result.title = _tr(language, "Нет номера для проверки", "No phone number to check")
        return result

    if phonenumbers is None:
        return _fallback_phone(value, language)

    digits_only = re.sub(r"\D", "", value)
    if len(digits_only) <= 6 and not value.startswith("+"):
        result = make_result("phone", value, 0, [["info", _tr(
            language,
            "Похоже на короткий сервисный номер. Для него нельзя применить обычную международную проверку.",
            "This looks like a short service number. Standard international number validation does not apply.")]], [], {
                "normalized": digits_only,
                "note": _tr(language,
                    "Короткие номера зависят от страны и оператора. Проверьте стоимость у своего оператора.",
                    "Short codes depend on the country and carrier.")
            })
        result.level = "info"
        result.title = _tr(language, "Короткий номер", "Short number")
        return result

    try:
        number = phonenumbers.parse(value, default_region)
    except NumberParseException:
        result = make_result("phone", value, 0, [["warn", _tr(
            language,
            "Номер не удалось разобрать. Укажите код страны, например +44, или введите номер в национальном формате.",
            "The number could not be parsed. Include a country code, such as +44, or enter it in a valid national format.")]])
        result.level = "info"
        result.title = _tr(language, "Не удалось распознать номер", "Could not parse the number")
        return result

    digits = str(number.country_code) + str(number.national_number)
    e164 = phonenumbers.format_number(number, PhoneNumberFormat.E164)
    international = phonenumbers.format_number(number, PhoneNumberFormat.INTERNATIONAL)
    region = phonenumbers.region_code_for_number(number)
    country = _region_name(region, language)
    reasons = []
    advice = []
    score = 0

    possible = phonenumbers.is_possible_number(number)
    valid = phonenumbers.is_valid_number(number)
    number_label, number_kind = _number_type(number, language)

    if not possible:
        score = 45
        reasons.append(["bad", _tr(
            language, "Длина или структура номера не соответствует плану нумерации.",
            "The number length or structure does not match the numbering plan.")])
    elif not valid:
        score = 30
        reasons.append(["warn", _tr(
            language, "Номер по длине возможен, но его диапазон не подтверждён как действующий.",
            "The number length is possible, but its range is not confirmed as valid.")])
    else:
        reasons.append(["good", _tr(
            language, "Номер соответствует известному формату нумерации.",
            "The number matches a recognized numbering format.")])

    if number_kind == PhoneNumberType.PREMIUM_RATE:
        score = max(score, 60)
        reasons.append(["warn", _tr(
            language, "Это платный диапазон. Не звоните, пока не проверите тариф у оператора.",
            "This is a premium-rate range. Check the charge with your carrier before calling.")])
        advice.append(_tr(
            language, "Не перезванивайте на номер, если не знаете, кто звонил и сколько стоит звонок.",
            "Do not call back unless you know who called and what the call will cost."))
    elif number_kind == PhoneNumberType.TOLL_FREE:
        reasons.append(["info", _tr(
            language, "Номер относится к бесплатному диапазону; это не подтверждает личность звонящего.",
            "The number is in a toll-free range; this does not verify the caller's identity.")])
    elif number_kind == PhoneNumberType.VOIP:
        reasons.append(["info", _tr(
            language, "Это VoIP-номер. Сам по себе такой тип не означает мошенничество.",
            "This is a VoIP number. That type alone does not indicate fraud.")])

    if len(set(digits[-7:])) == 1 and len(digits) >= 7:
        reasons.append(["info", _tr(
            language, "В конце номера повторяется одна цифра. Это лишь особенность шаблона, не признак мошенничества.",
            "The last digits repeat. This is only a number pattern, not evidence of fraud.")])

    if blacklist.is_phone_listed(digits):
        score = 100
        reasons.insert(0, ["bad", _tr(
            language, "Номер есть в вашем чёрном списке.",
            "This number is on your blocklist.")])

    if valid:
        reasons.append(["info", _tr(
            language, "Международный формат: %s. Регион: %s. Тип: %s." % (international, country, number_label),
            "International format: %s. Region: %s. Type: %s." % (international, country, number_label))])

    reasons.append(["info", _tr(
        language,
        "Проверка локальная: база жалоб и владелец номера не определяются. Корректный формат не доказывает безопасность звонка.",
        "This is a local format check. It does not query complaint databases or identify the owner. A valid format does not prove a call is safe.")])

    if not advice:
        advice.append(_tr(
            language,
            "Если звонящий просит коды, пароли, перевод денег или установить приложение — завершите разговор и свяжитесь с организацией по официальному номеру.",
            "If the caller asks for codes, passwords, a money transfer or an app installation, end the call and contact the organization through its official number."))

    result = make_result("phone", value, score, reasons, advice, {
        "normalized": digits,
        "display": international,
        "e164": e164,
        "country": country,
        "number_type": number_label,
        "note": _tr(language,
            "Оценка основана на формате и типе номера, а не на репутации или личности владельца.",
            "The assessment is based on number format and type, not reputation or owner identity.")
    })
    if language == "en":
        result.title = {
            "ok": "No obvious format issues",
            "warn": "Number needs verification",
            "danger": "High format-related risk",
        }.get(result.level, "Phone number result")
    return result


def _fallback_phone(value, language):
    """Упрощённая проверка формата, если библиотека phonenumbers не установлена.

    Только длина, код страны и ваш чёрный список. Схемы мошенничества и репутацию номера она не оценивает.
    """
    hint = _tr(
        language,
        "Библиотека phonenumbers не найдена, поэтому выполнена упрощённая проверка формата. Для полной проверки выполните: python -m pip install -r requirements.txt",
        "The phonenumbers library is not installed, so only a simplified format check was done. For the full check run: python -m pip install -r requirements.txt")

    def info(title_ru, title_en, reason_ru, reason_en, level="info"):
        r = make_result("phone", value, 0, [["warn", _tr(language, reason_ru, reason_en)], ["info", hint]])
        r.level = level
        r.title = _tr(language, title_ru, title_en)
        return r

    if not re.fullmatch(r"[+0-9\s().-]+", value):
        return info("Не удалось распознать номер", "Could not parse the number",
                    "В номере допустимы только цифры, пробелы и символы + ( ) - .",
                    "A phone number may contain only digits, spaces and + ( ) - .")
    digits_only = re.sub(r"\D", "", value)
    if len(digits_only) <= 6 and not value.startswith("+"):
        r = info("Короткий номер", "Short number",
                 "Похоже на короткий сервисный номер. Для него нельзя применить обычную международную проверку.",
                 "This looks like a short service number. Standard international number validation does not apply.")
        r.extra = {"normalized": digits_only, "fallback": True}
        return r

    if value.startswith("+"):
        digits = digits_only
    elif value.startswith("00") and len(digits_only) > 4:
        digits = digits_only[2:]
    elif len(digits_only) == 11 and digits_only[0] == "8":
        digits = "7" + digits_only[1:]
    elif len(digits_only) == 10 and digits_only[0] in "3489":
        digits = "7" + digits_only          # по умолчанию считаем номер российским, как и основная проверка
    else:
        digits = digits_only

    country = None
    for n in (3, 2, 1):
        if digits[:n] in COUNTRIES:
            country = COUNTRIES[digits[:n]]
            break

    reasons, score = [], 0
    if not 8 <= len(digits) <= 15 or (digits.startswith("7") and len(digits) != 11):
        score = 45
        reasons.append(["bad", _tr(language, "Длина номера не соответствует международному формату.",
                                   "The number length does not match the international format.")])
    elif country is None:
        score = 30
        reasons.append(["warn", _tr(language, "Код страны в номере не распознан.", "The country code was not recognized.")])
    else:
        reasons.append(["good", _tr(language, "Длина и код страны выглядят корректно (%s)." % country,
                                    "Length and country code look valid (%s)." % country)])
    if blacklist.is_phone_listed(digits):
        score = 100
        reasons.insert(0, ["bad", _tr(language, "Номер есть в вашем чёрном списке.", "This number is on your blocklist.")])
    reasons.append(["info", hint])
    reasons.append(["info", _tr(language,
                                "Проверка локальная: база жалоб и владелец номера не определяются. Корректный формат не доказывает безопасность звонка.",
                                "This is a local format check. It does not query complaint databases or identify the owner.")])
    result = make_result("phone", value, score, reasons, [_tr(
        language,
        "Если звонящий просит коды, пароли, перевод денег или установить приложение — завершите разговор и свяжитесь с организацией по официальному номеру.",
        "If the caller asks for codes, passwords, a money transfer or an app installation, end the call and contact the organization through its official number.")], {
        "normalized": digits, "display": "+" + digits, "country": country, "fallback": True,
        "note": _tr(language, "Упрощённая проверка формата: установите phonenumbers для полной проверки.",
                    "Simplified format check: install phonenumbers for the full check.")})
    if language == "en":
        result.title = {"ok": "No obvious format issues", "warn": "Number needs verification",
                        "danger": "High format-related risk"}.get(result.level, "Phone number result")
    return result
