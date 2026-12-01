# -*- coding: utf-8 -*-
"""ИИ-помощник по кибербезопасности.

1) Если на компьютере запущена Ollama (https://ollama.com) — отвечает локальная языковая модель.
   Ничего не уходит в интернет: запросы идут только на 127.0.0.1.
2) Если Ollama нет — отвечает встроенный помощник: проверяет ссылки/номера из сообщения
   и подбирает ответ из базы советов.
"""
from __future__ import annotations

import json
import re
import urllib.request
import urllib.error

from . import url_checker, phone_checker, text_analyzer

SYSTEM_PROMPT = (
    "You are Cyber AI, a practical cybersecurity assistant for everyday users. "
    "Use clear, natural language and keep answers focused. "
    "Start with a short conclusion, explain the relevant warning signs, then give "
    "numbered next steps when action is needed. Help users recognize phishing, "
    "scam calls and messages, and protect their accounts, passwords, phones and computers. "
    "Treat local scan results as evidence and do not contradict them. "
    "Never claim that a link or phone number is definitely safe; describe risk with suitable caution. "
    "If the user has already clicked a link, shared a code or installed an app, put the immediate "
    "protective steps first. For unrelated questions, answer briefly and return gently to cybersecurity. "
    "Do not help create phishing, malware or scams."
)


def _system_prompt(language):
    """Build a single, unambiguous language instruction for the selected reply language."""
    if language == "en":
        language_rule = (
            "LANGUAGE REQUIREMENT: Reply entirely in English. This rule has priority over "
            "the language used by the user, conversation history, and local scan notes. "
            "Translate any relevant information from Russian scan notes into natural English. "
            "Do not include Russian text unless the user explicitly asks for a translation or quote."
        )
    else:
        language_rule = (
            "ЯЗЫК ОТВЕТА: отвечай полностью на русском языке. Это правило важнее языка "
            "сообщения пользователя, истории диалога и заметок локальной проверки. "
            "Не переходи на английский без прямой просьбы пользователя."
        )
    return SYSTEM_PROMPT + "\n\n" + language_rule


# быстрые вопросы для кнопок в чате
QUICK_PROMPTS = (
    ("Я перешёл по ссылке", "Я перешёл по подозрительной ссылке. Что делать?"),
    ("Звонят из банка", "Мне позвонили «из банка» и просят код из SMS. Что делать?"),
    ("Защитить аккаунты", "Дай рекомендации, как защитить мои аккаунты и пароли."),
    ("Признаки фишинга", "Как распознать фишинг в письмах и SMS?"),
)

KB = (
    (("перешел", "перешёл", "нажал", "открыл ссылк", "кликнул"),
     "Если вы перешли по подозрительной ссылке:\n1. Ничего не вводите и закройте страницу.\n2. Если что-то скачалось — не запускайте, удалите и проверьте систему антивирусом.\n3. Если ввели пароль — сразу смените его (и везде, где он повторяется), включите двухфакторную защиту, завершите чужие сеансы в настройках аккаунта.\n4. Если ввели данные карты — позвоните в банк по номеру с обратной стороны карты и попросите заблокировать её."),
    (("распознать", "признаки фишинга", "как понять", "фишинг"),
     "Признаки фишинга:\n• срочность и угрозы («заблокируем через час»);\n• просьба ввести пароль, код из SMS, данные карты;\n• ссылка с чужим или «почти правильным» доменом;\n• обещание денег, призов, выплат;\n• просьба никому не говорить.\nПроверьте подозрительную ссылку или текст на вкладках «Ссылки» и «Текст»."),
    (("безопасный счет", "безопасный счёт", "служба безопасности", "звонят из банка", "звонок из банка", "сотрудник банка", "следователь"),
     "Если звонят «из банка», «полиции» или «Центробанка»: это мошенники, если просят код, перевод или «безопасный счёт». Банк никогда не просит коды из SMS и не предлагает переводить деньги на другой счёт. Положите трубку и сами позвоните в банк по номеру с карты или официального сайта."),
    (("код из смс", "код из sms", "смс код", "sms код", "одноразовый код"),
     "Код из SMS нельзя называть никому: ни «сотруднику банка», ни «курьеру», ни знакомым в переписке. По этому коду мошенник подтверждает вход или перевод от вашего имени."),
    (("парол",),
     "Хороший пароль — длинный (от 12–14 символов) и уникальный для каждого сервиса. Удобнее всего хранить их в менеджере паролей и включить двухфакторную аутентификацию. Если пароль где-то утёк или вы ввели его на сомнительном сайте — смените его немедленно."),
    (("двухфактор", "2fa", "двухэтап"),
     "Двухфакторная аутентификация — второй подтверждающий шаг при входе. Лучше использовать приложение-аутентификатор или ключ безопасности, а не SMS. Включите её в первую очередь для почты, банков и соцсетей."),
    (("wifi", "wi-fi", "вайфай", "публичн"),
     "В публичных Wi-Fi не заходите в банк и не вводите пароли без необходимости. Проверяйте точное название сети у персонала, включайте VPN и отключите автоподключение к открытым сетям."),
    (("anydesk", "teamviewer", "удаленн", "удалённ", "вирус", "троян"),
     "Если вас просят установить AnyDesk, TeamViewer или «приложение банка» по ссылке — это почти всегда мошенничество. Такие программы дают полный доступ к телефону. Если уже установили: отключите интернет, удалите программу, смените пароли с другого устройства и позвоните в банк."),
    (("взломал", "взлом", "угнали аккаунт", "украли аккаунт"),
     "Если аккаунт взломали:\n1. Сменить пароль (с доверенного устройства) и завершить все сеансы.\n2. Включить двухфакторную защиту.\n3. Проверить привязанную почту, телефон и пересылку писем.\n4. Предупредить друзей, что от вашего имени могут просить деньги.\n5. Обратиться в поддержку сервиса."),
    (("мама", "это я", "новый номер", "одолжи", "займи"),
     "Просьбы о деньгах от «родных» с нового номера — частая схема. Не переводите ничего сразу: позвоните человеку по старому номеру или задайте вопрос, ответ на который знает только он."),
    (("qr", "кьюар", "куаркод"),
     "QR-коды тоже могут вести на фишинг («квишинг»). Не сканируйте коды из случайных писем и с наклеек поверх других, а открытую ссылку проверяйте здесь перед вводом данных."),
    (("что ты умеешь", "помощь", "помоги", "что умеешь", "команды"),
     "Я умею:\n• проверять ссылки (вкладка «Ссылки»);\n• искать слова-маркеры обмана в тексте (вкладка «Текст»);\n• оценивать телефонные номера (вкладка «Телефон»);\n• отвечать на вопросы по безопасности — просто напишите вопрос или вставьте ссылку/номер прямо сюда."),
)

DEFAULT_ANSWER = (
    "Я могу проверить ссылку или номер телефона — просто вставьте их в сообщение. "
    "Также могу подсказать, как распознать фишинг, что делать после перехода по ссылке, "
    "как защитить пароли и аккаунты. Для более развёрнутых ответов подключите локальную модель Ollama (кнопка «Настроить»)."
)


# ---------------------------------------------------------------- Ollama
def ollama_status(base_url, timeout=1.5):
    """Возвращает (доступна?, список моделей)."""
    try:
        with urllib.request.urlopen(base_url.rstrip("/") + "/api/tags", timeout=timeout) as r:
            data = json.loads(r.read().decode("utf-8"))
        return True, [m.get("name", "") for m in data.get("models", [])]
    except Exception:
        return False, []


def _pick_model(want, installed):
    if not installed:
        return want
    if want in installed:
        return want
    for name in installed:
        if name.split(":")[0] == want.split(":")[0]:
            return name
    return installed[0]


def _ollama_chat(settings, messages, on_token=None, cancel_event=None, on_response=None):
    """Спрашивает Ollama. Если передан on_token — ответ приходит кусками (потоком)."""
    ok, installed = ollama_status(settings["ollama_url"])
    if not ok:
        raise RuntimeError("Ollama недоступна")
    model = _pick_model(settings["ollama_model"], installed)
    stream = on_token is not None
    body = json.dumps({
        "model": model, "messages": messages, "stream": stream,
        "options": {"temperature": 0.3, "num_ctx": 4096},
    }).encode("utf-8")
    req = urllib.request.Request(settings["ollama_url"].rstrip("/") + "/api/chat", data=body,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=240) as r:
        if on_response:
            on_response(r)
        if not stream:
            data = json.loads(r.read().decode("utf-8"))
            return data["message"]["content"].strip(), model
        parts = []
        for raw in r:
            raw = raw.strip()
            if not raw:
                continue
            if cancel_event is not None and cancel_event.is_set():
                break
            data = json.loads(raw.decode("utf-8"))
            if data.get("error"):
                raise RuntimeError(data["error"])
            chunk = (data.get("message") or {}).get("content", "")
            if chunk:
                parts.append(chunk)
                on_token(chunk)
            if data.get("done"):
                break
    return "".join(parts).strip(), model


def pull_model(base_url, model, on_progress, cancel_event=None):
    """Скачивает модель через Ollama (как команда `ollama pull`). on_progress(текст, доля 0..1 или None)."""
    body = json.dumps({"model": model, "stream": True}).encode("utf-8")
    req = urllib.request.Request(base_url.rstrip("/") + "/api/pull", data=body,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        for raw in r:
            raw = raw.strip()
            if not raw:
                continue
            if cancel_event is not None and cancel_event.is_set():
                break
            data = json.loads(raw.decode("utf-8"))
            if data.get("error"):
                raise RuntimeError(data["error"])
            status = data.get("status", "")
            total, done = data.get("total"), data.get("completed")
            frac = (done / total) if total and done is not None else None
            on_progress(status, frac)
            if status == "success":
                return True
    return True


# ---------------------------------------------------------------- проверка вложенного в сообщение
def _inspect(message):
    urls = text_analyzer.extract_urls(message)
    phones = text_analyzer.extract_phones(message)
    lines, results = [], []
    for u in urls[:5]:
        r = url_checker.analyze_url(u)
        if r.level != "info":
            results.append(r)
            lines.append("Ссылка %s: %s, риск %d %%. %s" % (u, r.title, r.score, "; ".join(t for s, t in r.reasons if s in ("bad", "warn"))[:300]))
    for p in phones[:3]:
        r = phone_checker.analyze_phone(p)
        if r.level != "info":
            results.append(r)
            lines.append("Номер %s: %s, риск %d %%. %s" % (p, r.title, r.score, "; ".join(t for s, t in r.reasons if s in ("bad", "warn"))[:300]))
    if not urls and not phones and len(message) > 60:
        tr = text_analyzer.analyze_text(message)
        if tr.score >= 30:
            lines.append("Текст сообщения: %s, риск %d %%. Маркеры: %s" % (tr.title, tr.score, "; ".join("%s — %s" % (k, ", ".join(v)) for k, v in tr.extra.get("markers", {}).items())))
    return lines, results


def _kb_answer(message):
    low = message.lower().replace("ё", "е")
    best, best_hits = None, 0
    for keys, answer in KB:
        hits = sum(1 for k in keys if k.replace("ё", "е") in low)
        if hits > best_hits:
            best, best_hits = answer, hits
    return best


def recommendations(results):
    """Короткий план действий по результатам локальной проверки."""
    worst = max((r.score for r in results), default=0)
    if not results:
        return ""
    if worst >= 60:
        steps = ["Не переходите по ссылке, не перезванивайте и не отвечайте на сообщение.",
                 "Никому не сообщайте коды из SMS, пароли и данные карты.",
                 "Если уже ввели данные — смените пароль и позвоните в банк по номеру с карты.",
                 "Добавьте ссылку/номер в чёрный список и пожалуйтесь в приложении банка или оператору."]
    elif worst >= 30:
        steps = ["Не переходите по ссылке и не перезванивайте, пока не перепроверите отправителя.",
                 "Откройте сайт вручную через поиск или закладку, а не по ссылке из сообщения.",
                 "Свяжитесь с организацией по номеру с её официального сайта."]
    else:
        return ""
    return "Что делать:\n" + "\n".join("%d. %s" % (i, t) for i, t in enumerate(steps, 1))


def _english_topic_advice(message):
    """Return concise English guidance for common topics, even without Ollama."""
    text = message.casefold()
    topics = (
        (("clicked", "opened the link", "перешел", "перешёл", "нажал", "открыл ссылк"),
         "If you opened a suspicious link, close the page and do not enter any information. "
         "If you entered a password, change it from the official app or website and sign out of other sessions. "
         "If you entered payment details, contact your bank using the number on your card."),
        (("phishing", "recognize", "признаки фишинга", "как понять", "фишинг"),
         "Common phishing signs include unexpected urgency, threats, requests for passwords or one-time codes, "
         "lookalike domains, unexpected attachments, and promises of prizes or refunds. Open the service directly "
         "instead of following a message link."),
        (("bank", "sms code", "one-time code", "безопасный счет", "безопасный счёт", "звонят из банка", "код из смс"),
         "Do not share one-time codes, passwords or card details with callers. Hang up and contact the bank "
         "using the number on your card or in its official app."),
        (("password", "парол"),
         "Use a long, unique password for every account and store it in a reputable password manager. "
         "Enable multi-factor authentication, especially for your email and financial accounts."),
        (("two-factor", "2fa", "двухфактор", "двухэтап"),
         "Multi-factor authentication adds a second sign-in check. Where available, use an authenticator app "
         "or a security key, and protect your email account first."),
        (("wifi", "wi-fi", "public network", "публичн", "вайфай"),
         "Avoid accessing sensitive accounts on unfamiliar public Wi-Fi. Verify the network name with the venue, "
         "turn off automatic connection to open networks, and use your mobile connection for sensitive tasks."),
        (("anydesk", "teamviewer", "remote access", "удаленн", "удалённ"),
         "Be cautious if an unexpected caller asks you to install remote-access software. Do not give them access. "
         "If you already did, disconnect the session, remove access, change important passwords from another "
         "trusted device and contact your bank if financial information may be exposed."),
        (("hacked", "account stolen", "взлом", "угнали аккаунт", "украли аккаунт"),
         "Use the service's official recovery process from a trusted device, change the password, sign out of "
         "other sessions, enable multi-factor authentication and check recovery details for changes."),
        (("qr", "куаркод", "кьюар"),
         "QR codes can lead to phishing pages too. Check the destination address before opening it and never "
         "enter passwords or payment details on a page reached from an unexpected QR code."),
    )
    for keywords, answer in topics:
        if any(word in text for word in keywords):
            return answer
    return (
        "I can help assess suspicious links, phone numbers and messages, and explain how to protect your accounts. "
        "Paste the suspicious content here. The built-in assistant can give basic guidance; a local Ollama model "
        "provides more detailed conversational answers."
    )


def _builtin_reply(message, results, language):
    """Create a useful fallback response in the language selected in chat settings."""
    if language == "en":
        parts = []
        if results:
            parts.append("Local check results:")
            for result in results:
                kind = {"url": "Link", "phone": "Phone number", "text": "Message"}.get(result.kind, "Item")
                parts.append(f"- {kind}: risk {result.score}%.")
            highest = max(result.score for result in results)
            if highest >= 60:
                parts.append("Recommended steps:\n1. Do not open the link or call back the number.\n"
                             "2. Do not share verification codes, passwords or payment details.\n"
                             "3. If you shared sensitive information, contact the relevant provider or bank through its official channel.")
            elif highest >= 30:
                parts.append("Take a moment to verify the sender. Open the service directly using its official app or website.")
        parts.append(_english_topic_advice(message))
        return "\n\n".join(parts)

    parts = []
    if results:
        parts.append("Результаты проверки:\n" + "\n".join(
            f"• {result.title} — риск {result.score} %" for result in results
        ))
        parts.append(recommendations(results))
    answer = _kb_answer(message)
    if answer:
        parts.append(answer)
    if not parts:
        parts.append(DEFAULT_ANSWER)
    return "\n\n".join(part for part in parts if part)


def reply(message, history, settings, on_token=None, cancel_event=None, on_response=None):
    """Generate a reply in the language selected by the user.

    Conversation history is kept for context, but it must never override the
    current language preference. If Ollama is unavailable, a bilingual local
    fallback is used instead.
    """
    message = (message or "").strip()
    language = settings.get("assistant_language", "ru")
    lines, results = _inspect(message)
    if language == "en":
        context = ("\n\nLocal scan notes (translate these notes into English in your answer):\n" +
                   "\n".join(lines)) if lines else ""
    else:
        context = ("\n\nРезультаты локальной проверки:\n" + "\n".join(lines)) if lines else ""

    if settings.get("use_llm", True):
        try:
            messages = ([{"role": "system", "content": _system_prompt(language)}] +
                        history[-8:] +
                        [{"role": "user", "content": message + context}])
            answer, model = _ollama_chat(settings, messages, on_token, cancel_event, on_response)
            if cancel_event is not None and cancel_event.is_set():
                return "", "Остановлено пользователем"
            return answer, "Ollama · " + model
        except Exception:
            if cancel_event is not None and cancel_event.is_set():
                return "", "Остановлено пользователем"

    answer = _builtin_reply(message, results, language)
    if on_token:
        on_token(answer)
    source = "Built-in assistant" if language == "en" else "Встроенный помощник"
    return answer, source
