# -*- coding: utf-8 -*-
"""Справочные данные: бренды, подозрительные зоны, сокращатели ссылок и т.д."""

# бренд (часть названия) -> официальные домены
BRANDS = {
    "sberbank": ("sberbank.ru", "sber.ru", "sberbank.com"),
    "sber": ("sberbank.ru", "sber.ru", "sbermarket.ru", "sberdevices.ru", "sberbank.com"),
    "tinkoff": ("tinkoff.ru", "tbank.ru", "tinkoff.com"),
    "tbank": ("tbank.ru", "tinkoff.ru"),
    "gosuslugi": ("gosuslugi.ru",),
    "nalog": ("nalog.gov.ru", "nalog.ru"),
    "vk": ("vk.com", "vk.ru", "vk.me", "vkontakte.ru"),
    "yandex": ("yandex.ru", "yandex.com", "ya.ru", "yandex.net", "yandex.by", "yandex.kz"),
    "alfabank": ("alfabank.ru", "alfabank.com"),
    "vtb": ("vtb.ru",),
    "ozon": ("ozon.ru", "ozon.com"),
    "wildberries": ("wildberries.ru", "wb.ru"),
    "avito": ("avito.ru",),
    "cdek": ("cdek.ru",),
    "pochta": ("pochta.ru",),
    "raiffeisen": ("raiffeisen.ru", "raiffeisen.com"),
    "paypal": ("paypal.com", "paypal.me"),
    "apple": ("apple.com", "icloud.com"),
    "google": ("google.com", "google.ru", "gmail.com", "googleapis.com", "goo.gl", "gstatic.com"),
    "microsoft": ("microsoft.com", "live.com", "office.com", "microsoftonline.com", "outlook.com"),
    "amazon": ("amazon.com", "amazon.de", "amazon.co.uk", "amazonaws.com"),
    "netflix": ("netflix.com",),
    "binance": ("binance.com",),
    "telegram": ("telegram.org", "t.me", "telegram.me"),
    "whatsapp": ("whatsapp.com", "wa.me", "whatsapp.net"),
    "instagram": ("instagram.com",),
    "facebook": ("facebook.com", "fb.com"),
    "steam": ("steampowered.com", "steamcommunity.com", "steamstatic.com"),
    "dhl": ("dhl.com", "dhl.de"),
    "fedex": ("fedex.com",),
}

OFFICIAL = set()
for _v in BRANDS.values():
    OFFICIAL.update(_v)

# известные, популярные и безопасные сайты (используются и для обучения модели)
LEGIT_DOMAINS = [
    "google.com", "youtube.com", "wikipedia.org", "yandex.ru", "ya.ru", "vk.com", "mail.ru",
    "ozon.ru", "wildberries.ru", "avito.ru", "sberbank.ru", "sber.ru", "tinkoff.ru", "tbank.ru",
    "gosuslugi.ru", "habr.com", "github.com", "stackoverflow.com", "microsoft.com", "apple.com",
    "amazon.com", "netflix.com", "reddit.com", "linkedin.com", "bbc.com", "nytimes.com",
    "rbc.ru", "lenta.ru", "kinopoisk.ru", "2gis.ru", "hh.ru", "dns-shop.ru", "mvideo.ru",
    "citilink.ru", "cdek.ru", "pochta.ru", "nalog.gov.ru", "python.org", "stepik.org",
    "coursera.org", "telegram.org", "whatsapp.com", "paypal.com", "dropbox.com", "zoom.us",
    "spotify.com", "twitch.tv", "steampowered.com", "aliexpress.com", "booking.com",
    "ikea.com", "mozilla.org", "cloudflare.com", "alfabank.ru", "vtb.ru", "raiffeisen.ru",
    "mts.ru", "megafon.ru", "beeline.ru", "rzd.ru", "aeroflot.ru", "kaspersky.ru",
    "openai.com", "anthropic.com", "ubuntu.com", "gitlab.com", "medium.com", "notion.so",
]

TRUSTED = set(LEGIT_DOMAINS) | OFFICIAL

# бесплатные хостинги/конструкторы: на них легко выложить чужую страницу
USER_CONTENT_HOSTS = (
    "docs.google.com", "forms.gle", "sites.google.com", "drive.google.com",
    "storage.googleapis.com", "github.io", "pages.dev", "netlify.app", "vercel.app",
    "web.app", "firebaseapp.com", "weebly.com", "wixsite.com", "blogspot.com",
    "herokuapp.com", "glitch.me", "workers.dev", "000webhostapp.com", "tilda.ws",
)

SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "link", "icu", "buzz", "gq", "cf", "tk", "ml", "ga", "rest",
    "cam", "zip", "mov", "loan", "work", "support", "monster", "cyou", "sbs", "cfd", "quest",
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "clck.ru", "vk.cc",
    "rb.gy", "ow.ly", "shorturl.at", "tiny.cc", "buff.ly", "rebrand.ly", "u.to", "v.gd",
}

TWO_LEVEL_SUFFIXES = {
    "co.uk", "com.au", "co.jp", "com.br", "com.ru", "org.ru", "net.ru", "spb.ru", "msk.ru",
    "co.in", "com.tr", "com.ua", "co.za", "gov.ru", "org.uk", "com.cn", "com.kz",
}

URL_KEYWORDS = (
    "login", "signin", "sign-in", "verify", "verification", "secure", "security", "account",
    "update", "confirm", "banking", "wallet", "password", "passwd", "auth", "billing",
    "payment", "gift", "bonus", "prize", "free", "claim", "unlock", "suspend", "recover",
    "support", "helpdesk", "refund", "compensation", "viplata", "vyplata", "kompensaciya",
    "podtverdit", "razblokirovat",
)

RISKY_EXTENSIONS = (".exe", ".scr", ".apk", ".msi", ".bat", ".cmd", ".vbs", ".jar", ".iso", ".lnk", ".hta")

# похожие по виду буквы (кириллица/греческий -> латиница)
CONFUSABLES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i",
    "ј": "j", "ѕ": "s", "ԁ": "d", "ɡ": "g", "ӏ": "l", "α": "a", "ο": "o", "ν": "v",
}

# телефонные коды стран
COUNTRY_CODES = """
1:США / Канада;7:Россия / Казахстан;20:Египет;27:ЮАР;30:Греция;31:Нидерланды;32:Бельгия;33:Франция;
34:Испания;36:Венгрия;39:Италия;40:Румыния;41:Швейцария;43:Австрия;44:Великобритания;45:Дания;
46:Швеция;47:Норвегия;48:Польша;49:Германия;51:Перу;52:Мексика;53:Куба;54:Аргентина;55:Бразилия;
56:Чили;57:Колумбия;58:Венесуэла;60:Малайзия;61:Австралия;62:Индонезия;63:Филиппины;
64:Новая Зеландия;65:Сингапур;66:Таиланд;81:Япония;82:Южная Корея;84:Вьетнам;86:Китай;90:Турция;
91:Индия;92:Пакистан;93:Афганистан;94:Шри-Ланка;95:Мьянма;98:Иран;212:Марокко;213:Алжир;216:Тунис;
218:Ливия;220:Гамбия;221:Сенегал;222:Мавритания;223:Мали;224:Гвинея;225:Кот-д’Ивуар;
226:Буркина-Фасо;227:Нигер;228:Того;229:Бенин;230:Маврикий;231:Либерия;232:Сьерра-Леоне;233:Гана;
234:Нигерия;235:Чад;236:ЦАР;237:Камерун;238:Кабо-Верде;239:Сан-Томе и Принсипи;
240:Экваториальная Гвинея;241:Габон;242:Республика Конго;243:ДР Конго;244:Ангола;
245:Гвинея-Бисау;248:Сейшелы;249:Судан;250:Руанда;251:Эфиопия;252:Сомали;253:Джибути;254:Кения;
255:Танзания;256:Уганда;257:Бурунди;258:Мозамбик;260:Замбия;261:Мадагаскар;263:Зимбабве;
264:Намибия;265:Малави;266:Лесото;267:Ботсвана;268:Эсватини;269:Коморы;351:Португалия;
352:Люксембург;353:Ирландия;354:Исландия;355:Албания;356:Мальта;357:Кипр;358:Финляндия;
359:Болгария;370:Литва;371:Латвия;372:Эстония;373:Молдова;374:Армения;375:Беларусь;376:Андорра;
377:Монако;378:Сан-Марино;380:Украина;381:Сербия;382:Черногория;383:Косово;385:Хорватия;
386:Словения;387:Босния и Герцеговина;389:Северная Македония;420:Чехия;421:Словакия;
423:Лихтенштейн;501:Белиз;502:Гватемала;503:Сальвадор;504:Гондурас;505:Никарагуа;506:Коста-Рика;
507:Панама;591:Боливия;592:Гайана;593:Эквадор;595:Парагвай;597:Суринам;598:Уругвай;852:Гонконг;
853:Макао;855:Камбоджа;856:Лаос;880:Бангладеш;881:Международные спутниковые сети;
882:Международные сети;883:Международные сети;886:Тайвань;960:Мальдивы;961:Ливан;962:Иордания;
963:Сирия;964:Ирак;965:Кувейт;966:Саудовская Аравия;967:Йемен;968:Оман;971:ОАЭ;972:Израиль;
973:Бахрейн;974:Катар;975:Бутан;976:Монголия;977:Непал;992:Таджикистан;993:Туркменистан;
994:Азербайджан;995:Грузия;996:Киргизия;998:Узбекистан
"""
COUNTRIES = {}
for _item in COUNTRY_CODES.replace("\n", "").split(";"):
    if ":" in _item:
        _code, _name = _item.split(":", 1)
        COUNTRIES[_code.strip()] = _name.strip()

# коды, которые нередко встречаются в схемах «пропущенный звонок — перезвоните» (wangiri)
WANGIRI_PREFIXES = {"216", "222", "224", "225", "226", "232", "234", "252", "255", "257"}
VIRTUAL_NETWORK_PREFIXES = {"881", "882", "883"}
# карибские коды +1 (часто в схемах «перезвоните нам» с платными звонками)
CARIBBEAN_AREA_CODES = {
    "242", "246", "264", "268", "284", "345", "441", "473", "649", "664",
    "721", "758", "767", "784", "809", "829", "849", "868", "869", "876",
}
TOLL_FREE_NANP = {"800", "833", "844", "855", "866", "877", "888"}
