# -*- coding: utf-8 -*-
"""Проверки логики анализатора. Запуск:  python -m unittest discover tests -v"""
import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from core import entities, phone_checker  # noqa: E402
from core.analyzer import analyze  # noqa: E402
from core.text_analyzer import analyze_text  # noqa: E402

VISA_TEST = "4111 1111 1111 1111"   # общеизвестный тестовый номер, проходит проверку Луна


class RequirementsTest(unittest.TestCase):
    def test_requirements_is_valid(self):
        with open(os.path.join(ROOT, "requirements.txt"), "rb") as f:
            data = f.read().decode("utf-8")
        self.assertNotIn("\\n", data, "в файле не должно быть буквального \\n")
        self.assertTrue(data.endswith("\n"))
        for line in data.splitlines():
            self.assertRegex(line.strip(), r"^[A-Za-z0-9_.\-]+([<>=!~]=?[0-9A-Za-z.*]+)?$")


class EntitiesTest(unittest.TestCase):
    def test_luhn(self):
        self.assertTrue(entities.luhn_ok("4111111111111111"))
        self.assertFalse(entities.luhn_ok("4111111111111112"))

    def test_card_is_not_phone_and_is_masked(self):
        text = "Переведи на карту %s, звони +7 929 596 05 00" % VISA_TEST
        e = entities.extract_entities(text)
        self.assertEqual(len(e.cards), 1)
        self.assertEqual([p.value for p in e.phones], ["+7 929 596 05 00"])
        masked = entities.mask_sensitive(text)
        self.assertNotIn("4111", masked.replace("•••• •••• •••• 1111", ""))
        self.assertIn("1111", masked)

    def test_codes_masked(self):
        self.assertEqual(entities.mask_codes("Ваш код 482913"), "Ваш код ••••••")

    def test_amounts(self):
        e = entities.extract_entities("скинь 5 000 руб и ещё $50, 3к")
        values = sorted(int(a.info["amount"]) for a in e.amounts)
        self.assertEqual(values, [50, 3000, 5000])


class TextTest(unittest.TestCase):
    def test_money_request_example_is_flagged(self):
        r = analyze("быстро скинь нам 5000 рублей")
        self.assertGreaterEqual(r.score, 30)
        self.assertIn("money_request", [f.id for f in r.findings])
        self.assertEqual(r.confidence, "низкая")          # короткий текст — уверенность низкая

    def test_friendly_request_without_pressure_stays_low(self):
        self.assertLess(analyze("Скинь мне 500 рублей за обед, верну завтра").score, 30)

    def test_money_request_with_family_pressure_is_high(self):
        r = analyze("Мама, у меня новый номер, срочно скинь 5000 рублей на карту, потом объясню")
        self.assertGreaterEqual(r.score, 60)

    def test_card_plus_money_request_is_high(self):
        r = analyze("Переведи 3000 руб на карту %s срочно" % VISA_TEST)
        self.assertGreaterEqual(r.score, 60)
        self.assertNotIn("4111 1111 1111 1111", r.subject)  # номер карты замаскирован в отчёте

    def test_benign_text(self):
        r = analyze("Привет! Завтра в 10 встречаемся у входа в университет, не опаздывай")
        self.assertLess(r.score, 30)

    def test_otp_notice_not_flagged(self):
        r = analyze_text("Ваш код подтверждения 482913. Никому не сообщайте его.")
        self.assertLess(r.score, 30)

    def test_classic_phishing_is_high(self):
        r = analyze("Ваша карта заблокирована. Срочно подтвердите пароль: http://sber-login.xyz/verify")
        self.assertGreaterEqual(r.score, 60)
        self.assertTrue(any(e.kind == "url" for e in r.entities))


class ModesTest(unittest.TestCase):
    def test_url_mode(self):
        r = analyze("http://sber-login.xyz/verify")
        self.assertEqual(r.mode, "url")
        self.assertGreaterEqual(r.score, 60)

    def test_ip_is_url_not_phone(self):
        self.assertEqual(analyze("185.12.34.5/login").mode, "url")

    def test_phone_mode(self):
        r = analyze("+7 929 596 05 00")
        self.assertEqual(r.mode, "phone")
        self.assertNotEqual(r.level, "info")

    def test_empty(self):
        self.assertEqual(analyze("   ").level, "info")


class PhoneFallbackTest(unittest.TestCase):
    def test_works_without_library(self):
        saved = phone_checker.phonenumbers
        phone_checker.phonenumbers = None
        try:
            r = phone_checker.analyze_phone("+7 929 596 05 00")
            self.assertEqual(r.level, "ok")
            self.assertTrue(r.extra.get("fallback"))
            self.assertEqual(phone_checker.analyze_phone("+7 123").level, "warn")
            self.assertEqual(phone_checker.analyze_phone("abc").level, "info")
        finally:
            phone_checker.phonenumbers = saved


class ReportTest(unittest.TestCase):
    def test_markdown_and_json(self):
        r = analyze("Ваша карта заблокирована. Срочно подтвердите пароль: http://sber-login.xyz/verify")
        md = r.to_markdown()
        for part in ("## Как получена оценка", "## Находки", "## Найденные объекты", "## Что делать", "## Ограничения проверки"):
            self.assertIn(part, md)
        self.assertIn('"score"', r.to_json())
        res = r.to_result()            # совместимость со старой карточкой результата и историей
        self.assertEqual(res.score, r.score)
        self.assertIn("report", res.extra)

    def test_local_only_meta(self):
        self.assertTrue(analyze("текст для проверки сообщения").meta["local_only"])


if __name__ == "__main__":
    unittest.main()
