# -*- coding: utf-8 -*-
"""Генератор демонстрационных обучающих данных.

ВАЖНО: это СИНТЕТИЧЕСКИЕ примеры, чтобы программа работала сразу после запуска.
Для реального качества дообучите модель на настоящих списках (см. train_model.py --help).
"""
import random

from .knowledge import LEGIT_DOMAINS, BRANDS, URL_KEYWORDS, SUSPICIOUS_TLDS

_SYL = ["ka", "to", "mi", "ra", "ne", "so", "lu", "vi", "da", "po", "re", "ta", "ni", "mo", "ba", "ge", "zu", "fi"]
_BRANDS = [b for b in BRANDS if len(b) >= 4]


def _word(rnd, n=None):
    return "".join(rnd.choice(_SYL) for _ in range(n or rnd.randint(2, 4)))


def _rand_str(rnd, n):
    return "".join(rnd.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(n))


def _typo(rnd, brand):
    i = rnd.randrange(len(brand))
    kind = rnd.choice(["swap", "sub", "dup", "drop", "leet"])
    if kind == "swap" and i < len(brand) - 1:
        return brand[:i] + brand[i + 1] + brand[i] + brand[i + 2:]
    if kind == "dup":
        return brand[:i] + brand[i] + brand[i:]
    if kind == "drop":
        return brand[:i] + brand[i + 1:]
    if kind == "leet":
        return brand.replace("o", "0", 1).replace("l", "1", 1) if ("o" in brand or "l" in brand) else brand + "1"
    return brand[:i] + rnd.choice("aeiou") + brand[i + 1:]


# ------------------------------------------------------------------ ссылки
def legit_url(rnd):
    d = rnd.choice(LEGIT_DOMAINS)
    sub = rnd.choice(["", "", "www.", "www.", "m.", "blog.", "docs.", "support.", "shop.", "id.", "accounts.", "help."])
    paths = ["", "/", "/about", "/news/2024/05/12/article-title-about-things", "/search?q=python+tutorial",
             "/product/%d" % rnd.randint(1000, 999999), "/catalog/phones/", "/blog/how-to-learn", "/watch?v=" + _rand_str(rnd, 11),
             "/user/profile", "/login", "/account/settings", "/help/contact", "/wiki/Python", "/ru/articles/%d/" % rnd.randint(1000, 999999),
             "/order/%d?ref=mail&utm_source=newsletter&utm_medium=email" % rnd.randint(10000, 999999), "/support", "/pay", "/careers/vacancy/%d" % rnd.randint(1, 9999)]
    scheme = rnd.choice(["https://"] * 9 + ["http://"])
    if rnd.random() < 0.08:
        scheme = ""
    return scheme + sub + d + rnd.choice(paths)


def phishing_url(rnd):
    brand = rnd.choice(_BRANDS)
    kw = rnd.choice(URL_KEYWORDS)
    kw2 = rnd.choice(URL_KEYWORDS)
    tld = rnd.choice(sorted(SUSPICIOUS_TLDS) + ["com", "ru", "net", "info", "online", "site", "org"])
    scheme = rnd.choice(["https://", "https://", "http://"])
    kind = rnd.randrange(12)
    if kind == 0:
        return "%s%s-%s.%s/%s" % (scheme, brand, kw, tld, rnd.choice(["", "login", "verify/" + _rand_str(rnd, 6)]))
    if kind == 1:
        return "%s%s.%s-%s.%s/%s" % (scheme, brand, kw, _word(rnd), tld, kw2)
    if kind == 2:
        ip = ".".join(str(rnd.randint(1, 254)) for _ in range(4))
        return "http://%s/%s/%s.php?id=%s" % (ip, brand, kw, _rand_str(rnd, 8))
    if kind == 3:
        return "%s%s.com@%s.%s/%s" % (scheme, brand, _word(rnd) + _word(rnd), tld, kw)
    if kind == 4:
        return "%s%s.%s/%s" % (scheme, _typo(rnd, brand), rnd.choice(["com", "ru", "net", tld]), rnd.choice(["", "signin", "account"]))
    if kind == 5:
        return "%sxn--%s-%s.%s/%s" % (scheme, _rand_str(rnd, 6), _rand_str(rnd, 4), rnd.choice(["com", "net", tld]), kw)
    if kind == 6:
        return "%s/%s" % (rnd.choice(["bit.ly", "tinyurl.com", "cutt.ly", "rb.gy", "clck.ru", "is.gd"]), _rand_str(rnd, rnd.randint(5, 8)))
    if kind == 7:
        return "%s%s.%s/%s/%s" % (scheme, _rand_str(rnd, rnd.randint(10, 18)), tld, kw, _rand_str(rnd, 10))
    if kind == 8:
        return "%s%s-%s-%s.%s" % (scheme, kw, kw2, _rand_str(rnd, 5), tld)
    if kind == 9:
        return "%s%s.%s/%s/%s/login.php?session=%s" % (scheme, _word(rnd), rnd.choice(["com", "net", "org"]), brand, kw, _rand_str(rnd, 12))
    if kind == 10:
        return "http://%s.%s/%s.%s" % (_word(rnd), tld, _word(rnd), rnd.choice(["apk", "exe", "scr"]))
    return "%s%s.%s.%s.%s.%s/%s" % (scheme, brand, kw, _word(rnd), _word(rnd), tld, kw2)


def make_urls(n_each=800, seed=7):
    rnd = random.Random(seed)
    data = [(legit_url(rnd), 0) for _ in range(n_each)] + [(phishing_url(rnd), 1) for _ in range(n_each)]
    rnd.shuffle(data)
    return data


# ------------------------------------------------------------------ тексты
_BANKS = ["Сбербанк", "Тинькофф", "ВТБ", "Альфа-Банк", "Райффайзен", "Газпромбанк"]
_PHISH_RU = [
    "{bank}: ваша карта заблокирована. Для разблокировки перейдите по ссылке {link}",
    "Уважаемый клиент, зафиксирована подозрительная операция на {amount} руб. Срочно подтвердите данные карты: {link}",
    "Вам начислена компенсация {amount} рублей. Получите выплату по ссылке {link} в течение {hours} часов",
    "Здравствуйте, это служба безопасности {bank}. Назовите код из СМС, чтобы отменить перевод на {amount} руб.",
    "Ваш аккаунт будет удалён через {hours} часа. Подтвердите пароль: {link}",
    "Вы выиграли приз! Для получения оплатите комиссию {amount} руб. на карту {card}.",
    "Мама, у меня новый номер, срочно переведи {amount} руб. на карту, потом объясню",
    "Ваша посылка задержана на таможне. Оплатите пошлину {amount} руб. по ссылке {link}",
    "Сотрудник Центробанка: переведите деньги на безопасный счёт и никому не сообщайте об этом разговоре",
    "Госуслуги: ваш профиль заблокирован. Для восстановления доступа введите логин и пароль на {link}",
    "Установите приложение AnyDesk, чтобы сотрудник банка помог защитить ваши средства",
    "Работа на дому, доход от {amount} руб. в день, без опыта. Пишите в телеграм",
    "Гарантированный доход от инвестиций, удвоим вложения за {hours} часов. Переходите по ссылке {link}",
    "Налоговая служба: у вас задолженность {amount} руб. Оплатите штраф сегодня, иначе будет арест счетов: {link}",
    "Ваш номер телефона будет отключён. Срочно продлите договор по ссылке {link}",
    "Подтвердите получение выплаты {amount} руб. Введите номер карты, срок действия и CVC-код: {link}",
    "Курьер не смог доставить заказ. Уточните адрес и оплатите доставку по ссылке {link}",
    "Ваш аккаунт ВКонтакте взломан. Войдите по ссылке {link} и подтвердите код из SMS",
    "Добрый день! Вам одобрен кредит {amount} руб. без проверок. Для получения оплатите страховку {amount} руб.",
    "Внимание! Вход в ваш аккаунт с нового устройства. Если это не вы, срочно перейдите по ссылке {link}",
    "Привет, попал в аварию, нужны деньги срочно, скинь на карту {card}",
    "Сообщите коды из СМС сотруднику полиции, это конфиденциально и необходимо для вашей безопасности",
]
_PHISH_EN = [
    "Your {brand} account has been suspended. Verify your identity within {hours} hours: {link}",
    "Unusual sign-in activity detected. Confirm your password immediately: {link}",
    "Congratulations! You have won a prize. Click here to claim your reward: {link}",
    "Your package could not be delivered. Pay the customs fee of ${amount} here: {link}",
    "Final notice: your payment failed. Update your billing information now to avoid account closure {link}",
    "IRS: you owe back taxes. Pay now with gift cards or face legal action",
    "Dear customer, your online banking access will expire. Enter your security code at {link}",
    "Invest in crypto and get guaranteed returns of 200% in {hours} hours. Send bitcoin to this wallet",
    "Hi it's me, I lost my phone, can you send money urgently? Do not tell anyone",
    "Your Apple ID was locked for security reasons. Verify your account: {link}",
]
_LEGIT_RU = [
    "Привет! Во сколько встречаемся сегодня?",
    "Напоминаю, что завтра в {t} совещание по проекту",
    "Покупка {amount} руб. Магазин {shop}. Остаток {amount} руб.",
    "Ваш заказ №{n} доставлен. Спасибо, что выбрали нас!",
    "Купи хлеб и молоко по дороге домой",
    "Сегодня отличная погода, пойдём гулять?",
    "Отправил вам отчёт на почту, посмотрите, когда будет время",
    "Код подтверждения {code}. Никому его не сообщайте.",
    "Встреча перенесена на {t}, заходи в переговорную №{n}",
    "Спасибо за покупку! Чек отправлен на вашу почту.",
    "Ваша посылка прибыла в пункт выдачи, срок хранения 5 дней. Номер заказа {n}.",
    "Добрый день! Подскажите, пожалуйста, когда будет готов договор?",
    "Пароль от вайфая написан на холодильнике",
    "Мама, купить что-нибудь к ужину?",
    "Лекция по математике перенесена на четверг",
    "Поздравляю с днём рождения! Желаю счастья и здоровья!",
    "Рейс {n} вылетает по расписанию, регистрация открыта",
    "Списание {amount} руб. Перевод от Ивана. Баланс {amount} руб.",
    "Напоминаю про приём у врача завтра в {t}",
    "Скидка 10% на второй товар в нашем магазине до конца месяца",
    "Пришли мне фотки с поездки",
    "Счёт за интернет за октябрь оплачен, спасибо",
    "Смотри, интересная статья: {legit}",
    "Документация тут: {legit}",
    "Подробности на сайте {legit}",
    "Ваш заказ можно отследить здесь: {legit}",
    "Пароль для входа в учебный кабинет я отправил тебе лично, проверь сообщения",
    "Завтра сдаём лабораторную по программированию, не забудь взять ноутбук",
    "Код {code} для входа в приложение. Никому не сообщайте код, даже сотрудникам банка.",
    "Срочно нужна твоя подпись на документах, я в офисе до шести",
    "Поздравляем! Вы записаны на курс по Python, занятия начинаются в понедельник",
]
_LEGIT_EN = [
    "Hey, are we still on for lunch tomorrow?",
    "Your order #{n} has shipped and will arrive on Friday",
    "Meeting moved to {t}, see the updated invite",
    "Thanks for your purchase! Your receipt is attached.",
    "Reminder: your dentist appointment is tomorrow at {t}",
    "Happy birthday! Hope you have a great day",
    "Can you review my pull request when you get a chance?",
    "Your verification code is {code}. Do not share it with anyone.",
    "Check out this article: {legit}",
    "The report is ready, I will send it after lunch",
]


def _fill(rnd, tpl):
    link = rnd.choice([
        "http://%s-%s.%s/%s" % (rnd.choice(_BRANDS), rnd.choice(URL_KEYWORDS), rnd.choice(sorted(SUSPICIOUS_TLDS)), _rand_str(rnd, 4)),
        "bit.ly/%s" % _rand_str(rnd, 6),
        phishing_url(rnd),
    ])
    return tpl.format(
        bank=rnd.choice(_BANKS), brand=rnd.choice(["Apple", "PayPal", "Netflix", "Microsoft", "Amazon"]),
        link=link, amount=rnd.choice(["500", "1 500", "4 990", "15 000", "89 300", "250"]),
        hours=rnd.choice(["2", "6", "12", "24", "48"]), card="%04d %04d %04d %04d" % tuple(rnd.randint(0, 9999) for _ in range(4)),
        t=rnd.choice(["10:00", "14:30", "18:00", "9:15"]), n=rnd.randint(10, 99999), shop=rnd.choice(["Пятёрочка", "Магнит", "Лента", "Ozon"]),
        code=rnd.randint(1000, 999999), legit="https://" + rnd.choice(LEGIT_DOMAINS) + rnd.choice(["/", "/news/%d" % rnd.randint(1, 9999), "/docs/"]),
    )


def _noise(rnd, text):
    r = rnd.random()
    if r < 0.15:
        text = text.lower()
    elif r < 0.25:
        text = text.upper()
    if rnd.random() < 0.2:
        text = text.replace(".", "").replace(",", "")
    return text


def make_texts(n_each=700, seed=11):
    rnd = random.Random(seed)
    phish = _PHISH_RU * 2 + _PHISH_EN
    legit = _LEGIT_RU * 2 + _LEGIT_EN
    data = []
    for _ in range(n_each):
        data.append((_noise(rnd, _fill(rnd, rnd.choice(phish))), 1))
        data.append((_noise(rnd, _fill(rnd, rnd.choice(legit))), 0))
    rnd.shuffle(data)
    return data
