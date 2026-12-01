# -*- coding: utf-8 -*-
"""Главное окно Cyber AI (tkinter, минималистичный интерфейс)."""
import json
import queue
import threading
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

from core import (blacklist, chat, history as history_mod, models, phone_checker,
                  settings as settings_mod, text_analyzer, trainer, url_checker)
from core.paths import user_dir
from . import theme as T
from .i18n import tr

ACTIVE_LANGUAGE = "ru"
from .widgets import ResultCard, button, entry, label, text_box, install_clipboard

APP_NAME = "Cyber AI"


class Page(tk.Frame):
    title = ""
    subtitle = ""

    def __init__(self, app):
        super().__init__(app.content, bg=T.BG)
        self.app = app
        label(self, tr(self.title, app.settings.get("language", "ru")), T.F_TITLE, anchor="w").pack(fill="x", padx=28, pady=(24, 0))
        self.sub = label(self, tr(self.subtitle, app.settings.get("language", "ru")), T.F_BASE, T.MUTED, anchor="w", justify="left")
        self.sub.pack(fill="x", padx=28, pady=(2, 14))
        self.bind("<Configure>", lambda e: self.sub.config(wraplength=max(200, e.width - 56)))

    def on_show(self):
        pass


# ------------------------------------------------------------------ ссылки
class UrlPage(Page):
    title = "Проверка ссылок"
    subtitle = "Вставьте ссылку — сайт не открывается, проверяется только адрес."

    def __init__(self, app):
        super().__init__(app)
        row = tk.Frame(self, bg=T.BG)
        row.pack(fill="x", padx=28)
        self.var = tk.StringVar()
        self.entry = entry(row, self.var)
        self.entry.pack(side="left", fill="x", expand=True, ipady=8)
        self.entry.bind("<Return>", lambda e: self.run())
        button(row, "Проверить", self.run).pack(side="left", padx=(10, 0))
        button(row, "Вставить", self.paste, primary=False).pack(side="left", padx=(8, 0))
        self.card = ResultCard(self, on_blacklist=self.blacklist)
        self.card.pack(fill="both", expand=True, padx=28, pady=18)

    def paste(self):
        try:
            self.var.set(self.clipboard_get().strip())
        except tk.TclError:
            pass

    def run(self):
        res = url_checker.analyze_url(self.var.get())
        self.card.show(res)
        if res.level != "info":
            self.app.log(res)

    def blacklist(self, res):
        host = res.extra.get("host")
        if host:
            blacklist.add_domain(host)

    def on_show(self):
        self.entry.focus_set()


# ------------------------------------------------------------------ текст
class TextPage(Page):
    title = "Анализ текста"
    subtitle = "Вставьте SMS, письмо или сообщение — найдём слова-маркеры, ссылки и номера."

    def __init__(self, app):
        super().__init__(app)
        self.box = text_box(self, height=7)
        self.box.pack(fill="x", padx=28)
        self.box.tag_configure("hi", background="#5a2326", foreground="#ffd7d8")
        self.box.tag_configure("mid", background="#5a4318", foreground="#ffe8b8")
        row = tk.Frame(self, bg=T.BG)
        row.pack(fill="x", padx=28, pady=10)
        button(row, "Проанализировать", self.run).pack(side="left")
        button(row, "Вставить", self.paste, primary=False).pack(side="left", padx=8)
        button(row, "Очистить", self.clear, primary=False).pack(side="left")
        self.card = ResultCard(self)
        self.card.pack(fill="both", expand=True, padx=28, pady=(0, 18))

    def paste(self):
        try:
            self.box.delete("1.0", "end")
            self.box.insert("1.0", self.clipboard_get())
        except tk.TclError:
            pass

    def clear(self):
        self.box.delete("1.0", "end")
        self.box.tag_remove("hi", "1.0", "end")
        self.box.tag_remove("mid", "1.0", "end")

    def run(self):
        text = self.box.get("1.0", "end-1c")
        res = text_analyzer.analyze_text(text)
        self.box.tag_remove("hi", "1.0", "end")
        self.box.tag_remove("mid", "1.0", "end")
        for start, end, cat in res.extra.get("spans", []):
            weight = text_analyzer.MARKERS[cat][1]
            self.box.tag_add("hi" if weight >= 20 else "mid", "1.0+%dc" % start, "1.0+%dc" % end)
        self.card.show(res)
        if res.level != "info":
            self.app.log(res)

    def on_show(self):
        self.box.focus_set()


# ------------------------------------------------------------------ телефон
class PhonePage(Page):
    title = "Проверка телефона"
    subtitle = "Формат, страна, тип номера и известные схемы обмана. Работает офлайн."

    def __init__(self, app):
        super().__init__(app)
        row = tk.Frame(self, bg=T.BG)
        row.pack(fill="x", padx=28)
        self.var = tk.StringVar()
        self.entry = entry(row, self.var)
        self.entry.pack(side="left", fill="x", expand=True, ipady=8)
        self.entry.bind("<Return>", lambda e: self.run())
        button(row, "Проверить", self.run).pack(side="left", padx=(10, 0))
        self.card = ResultCard(self, on_blacklist=self.blacklist)
        self.card.pack(fill="both", expand=True, padx=28, pady=18)

    def run(self):
        res = phone_checker.analyze_phone(self.var.get(), language=self.app.settings.get("language", "ru"))
        self.card.show(res)
        if res.level != "info":
            self.app.log(res)

    def blacklist(self, res):
        digits = res.extra.get("normalized")
        if digits:
            blacklist.add_phone(digits)

    def on_show(self):
        self.entry.focus_set()


# ------------------------------------------------------------------ чат
class ChatPage(Page):
    title = "ИИ-помощник"
    subtitle = "Задайте вопрос по безопасности или вставьте подозрительную ссылку / номер — помощник проверит и подскажет, что делать."
    GREETING = ("Здравствуйте! Я помогу разобраться с подозрительными ссылками, звонками и сообщениями "
                "и дам рекомендации по защите аккаунтов. Выберите вопрос ниже или напишите свой.")

    def __init__(self, app):
        super().__init__(app)
        self.q = queue.Queue()
        self.messages = []
        self.busy = False
        bar = tk.Frame(self, bg=T.BG)
        bar.pack(fill="x", padx=28)
        self.status = label(bar, "", T.F_SMALL, T.MUTED)
        self.status.pack(side="left")
        self.assistant_lang = tk.StringVar(value=self.app.settings.get("assistant_language", "ru"))
        label(bar, "Язык ответов ИИ", T.F_SMALL, T.MUTED).pack(side="right", padx=(12, 5))
        lang_box = ttk.Combobox(bar, textvariable=self.assistant_lang, values=["Русский", "English"], state="readonly", width=10)
        lang_box.pack(side="right", padx=(8, 0))
        lang_box.set("English" if self.assistant_lang.get() == "en" else "Русский")
        lang_box.bind("<<ComboboxSelected>>", self.change_assistant_language)
        button(bar, "Настроить", self.open_settings, primary=False).pack(side="right")
        button(bar, "Новый диалог", self.new_dialog, primary=False).pack(side="right", padx=(0, 8))

        # Нижние элементы закрепляем ПЕРВЫМИ (side="bottom"), чтобы поле ввода всегда было видно,
        # а окно диалога занимало всё оставшееся место.
        row = tk.Frame(self, bg=T.BG)
        row.pack(side="bottom", fill="x", padx=28, pady=(0, 18))
        self.var = tk.StringVar()
        self.entry = entry(row, self.var)
        self.entry.pack(side="left", fill="x", expand=True, ipady=8)
        self.entry.bind("<Return>", lambda e: self.send())
        self.btn = button(row, "Отправить", self.send)
        self.btn.pack(side="left", padx=(10, 0))
        self.stop_btn = button(row, "Стоп", self.stop, primary=False)
        self.stop_btn.pack(side="left", padx=(8, 0))
        self.stop_btn.config(state="disabled")

        chips = tk.Frame(self, bg=T.BG)
        chips.pack(side="bottom", fill="x", padx=28, pady=(0, 8))
        interface_language = self.app.settings.get("language", "ru")
        for short, full in chat.QUICK_PROMPTS:
            caption = tr(short, interface_language)
            prompt = tr(full, interface_language)
            button(chips, caption, lambda t=prompt: self.ask(t), primary=False).pack(side="left", padx=(0, 8))

        self.log_box = tk.Text(self, height=4, relief="flat", bg=T.CARD, fg=T.FG, font=T.F_BASE, wrap="word",
                               highlightthickness=1, highlightbackground=T.BORDER, bd=0, padx=14, pady=10, cursor="arrow")
        self.log_box.pack(fill="both", expand=True, padx=28, pady=(10, 8))
        self.log_box.tag_configure("you", foreground=T.ACCENT, font=T.F_BOLD, spacing1=10)
        self.log_box.tag_configure("bot", foreground=T.OK, font=T.F_BOLD, spacing1=10)
        self.log_box.tag_configure("src", foreground=T.MUTED, font=T.F_SMALL)
        self.log_box.config(state="disabled")
        self._append("Cyber AI", tr(self.GREETING, self.app.settings.get("language", "ru")), "")

    # ---- вывод в окно диалога
    def _append(self, who, text, src):
        self.log_box.config(state="normal")
        self.log_box.insert("end", who + "\n", "you" if who == "Вы" else "bot")
        self.log_box.insert("end", text + "\n")
        if src:
            self.log_box.insert("end", src + "\n", "src")
        self.log_box.see("end")
        self.log_box.config(state="disabled")

    def _begin_bot(self):
        """Заголовок ответа; дальше текст дописывается по мере генерации."""
        self.log_box.config(state="normal")
        self.log_box.insert("end", "Cyber AI\n", "bot")
        self.log_box.mark_set("live", "end-1c")
        self.log_box.mark_gravity("live", "left")
        self.log_box.config(state="disabled")

    def _stream(self, chunk):
        self.log_box.config(state="normal")
        self.log_box.insert("end", chunk)
        self.log_box.see("end")
        self.log_box.config(state="disabled")

    def _finish_bot(self, answer, src):
        """Заменяем «черновик» из потока итоговым ответом и подписываем источник."""
        self.log_box.config(state="normal")
        self.log_box.delete("live", "end-1c")
        self.log_box.insert("end", answer + "\n")
        if src:
            self.log_box.insert("end", src + "\n", "src")
        self.log_box.see("end")
        self.log_box.config(state="disabled")

    # ---- статус Ollama
    def refresh_status(self):
        s = self.app.settings

        def work():
            ok, installed = chat.ollama_status(s["ollama_url"])
            self.q.put(("status", ok, installed))
        threading.Thread(target=work, daemon=True).start()
        self.after(150, self._poll)

    def _set_status(self, ok, installed):
        s = self.app.settings
        if s.get("use_llm") and ok:
            model = chat._pick_model(s["ollama_model"], installed)
            if installed:
                self.status.config(text=(tr("Локальная модель Ollama: %s", s.get("language", "ru")) % model), fg=T.OK)
            else:
                self.status.config(text=tr("Ollama запущена, но модель не скачана (Настроить → Скачать модель)", s.get("language", "ru")), fg=T.WARN)
        elif s.get("use_llm"):
            self.status.config(text=tr("●  Встроенный помощник (Ollama не найдена)", s.get("language", "ru")), fg=T.WARN)
        else:
            self.status.config(text=tr("●  Встроенный помощник", s.get("language", "ru")), fg=T.MUTED)

    # ---- диалог
    def new_dialog(self):
        if self.busy:
            return
        self.messages = []
        self.log_box.config(state="normal")
        self.log_box.delete("1.0", "end")
        self.log_box.config(state="disabled")
        self._append("Cyber AI", tr(self.GREETING, self.app.settings.get("language", "ru")), "")

    def ask(self, text):
        if self.busy:
            return
        self.var.set(text)
        self.send()

    def change_assistant_language(self, _event=None):
        self.app.settings["assistant_language"] = "en" if self.assistant_lang.get() == "English" else "ru"
        settings_mod.save(self.app.settings)

    def stop(self):
        if self.busy and getattr(self, "cancel_event", None):
            self.cancel_event.set()
            response = getattr(self, "active_response", None)
            if response is not None:
                try:
                    response.close()
                except Exception:
                    pass
            self.stop_btn.config(state="disabled")

    def send(self):
        text = self.var.get().strip()
        if not text or self.busy:
            return
        self.var.set("")
        self._append("Вы", text, "")
        self._begin_bot()
        self.busy = True
        self.cancel_event = threading.Event()
        self.active_response = None
        self.btn.config(state="disabled", text=tr("Думаю…", self.app.settings.get("language", "ru")))
        self.stop_btn.config(state="normal")
        hist = list(self.messages)
        settings = dict(self.app.settings)

        def work():
            try:
                answer, src = chat.reply(text, hist, settings, on_token=lambda t: self.q.put(("token", t)),
                                         cancel_event=self.cancel_event,
                                         on_response=lambda response: setattr(self, "active_response", response))
            except Exception as e:  # не роняем программу из-за ошибки ответа
                answer, src = "Не удалось получить ответ: %s" % e, "ошибка"
            self.q.put(("reply", text, answer, src))
        threading.Thread(target=work, daemon=True).start()
        self.after(60, self._poll)

    def _poll(self):
        try:
            while True:
                item = self.q.get_nowait()
                kind = item[0]
                if kind == "status":
                    self._set_status(item[1], item[2])
                elif kind == "token":
                    if not self.cancel_event.is_set():
                        self._stream(item[1])
                else:
                    _, text, answer, src = item
                    stopped = self.cancel_event.is_set() or src == "Остановлено пользователем"
                    if stopped:
                        self.log_box.config(state="normal")
                        self.log_box.insert("end", "\n" + tr("Генерация остановлена.", self.app.settings.get("language", "ru")) + "\n", "src")
                        self.log_box.config(state="disabled")
                    else:
                        self._finish_bot(answer, src)
                        self.messages += [{"role": "user", "content": text}, {"role": "assistant", "content": answer}]
                    self.busy = False
                    self.active_response = None
                    self.btn.config(state="normal", text=tr("Отправить", self.app.settings.get("language", "ru")))
                    self.stop_btn.config(state="disabled")
                    self.entry.focus_set()
                    if self.app.settings.get("save_chat_history", True):
                        from core.result import Result
                        self.app.log(Result("chat", text, 0, "info", "Вопрос помощнику", [["info", answer]], [], {"source": src}))
        except queue.Empty:
            pass
        if self.busy:  # пока идёт ответ — продолжаем опрашивать очередь
            self.after(60, self._poll)

    # ---- настройки
    def open_settings(self):
        win = tk.Toplevel(self)
        win.title(tr("Настройки ИИ", self.app.settings.get("language", "ru")))
        win.configure(bg=T.BG)
        win.geometry("560x520")
        win.transient(self.winfo_toplevel())
        s = self.app.settings
        use = tk.BooleanVar(value=s["use_llm"])
        url = tk.StringVar(value=s["ollama_url"])
        model = tk.StringVar(value=s["ollama_model"])
        save_hist = tk.BooleanVar(value=s["save_chat_history"])
        tk.Checkbutton(win, text=tr("Использовать локальную модель Ollama, если она запущена", self.app.settings.get("language", "ru")), variable=use, bg=T.BG, fg=T.FG,
                       selectcolor=T.CARD, activebackground=T.BG, activeforeground=T.FG, font=T.F_BASE).pack(anchor="w", padx=20, pady=(18, 8))
        label(win, "Адрес Ollama (только ваш компьютер)", T.F_SMALL, T.MUTED).pack(anchor="w", padx=20)
        entry(win, url).pack(fill="x", padx=20, ipady=6, pady=(2, 10))
        label(win, "Модель (например qwen2.5:3b, llama3.2:3b)", T.F_SMALL, T.MUTED).pack(anchor="w", padx=20)
        entry(win, model).pack(fill="x", padx=20, ipady=6, pady=(2, 10))
        tk.Checkbutton(win, text=tr("Сохранять вопросы к помощнику в историю", self.app.settings.get("language", "ru")), variable=save_hist, bg=T.BG, fg=T.FG,
                       selectcolor=T.CARD, activebackground=T.BG, activeforeground=T.FG, font=T.F_BASE).pack(anchor="w", padx=20)
        info = label(win, "", T.F_SMALL, T.MUTED, wraplength=440, justify="left")
        info.pack(anchor="w", padx=20, pady=8)

        def test():
            ok, installed = chat.ollama_status(url.get())
            info.config(text=(tr("Подключено. Модели: ", self.app.settings.get("language", "ru")) + (", ".join(installed) or tr("не установлены", self.app.settings.get("language", "ru")))) if ok else
                        tr("Ollama не отвечает. Установите её с ollama.com и запустите, затем нажмите «Скачать модель».", self.app.settings.get("language", "ru")),
                        fg=T.OK if ok else T.WARN)

        pq = queue.Queue()

        def pull():
            ok, _ = chat.ollama_status(url.get())
            if not ok:
                info.config(text=tr("Ollama не отвечает. Сначала установите её с ollama.com и запустите.", self.app.settings.get("language", "ru")), fg=T.WARN)
                return
            name = model.get().strip()
            pull_btn.config(state="disabled")
            info.config(text=tr("Скачивание %s…", self.app.settings.get("language", "ru")) % name, fg=T.MUTED)

            def work():
                try:
                    chat.pull_model(url.get(), name, lambda st, fr: pq.put(("p", st, fr)))
                    pq.put(("done", None, None))
                except Exception as e:
                    pq.put(("err", str(e), None))
            threading.Thread(target=work, daemon=True).start()
            win.after(200, poll_pull)

        def poll_pull():
            finished = False
            try:
                while True:
                    kind, a, b = pq.get_nowait()
                    if kind == "p":
                        pct = (" %d%%" % int(b * 100)) if b is not None else ""
                        info.config(text=tr("Скачивание: %s%s", self.app.settings.get("language", "ru")) % (a, pct), fg=T.MUTED)
                    elif kind == "done":
                        info.config(text=tr("Модель скачана и готова к работе.", self.app.settings.get("language", "ru")), fg=T.OK)
                        finished = True
                    else:
                        info.config(text=tr("Ошибка скачивания: %s", self.app.settings.get("language", "ru")) % a, fg=T.DANGER)
                        finished = True
            except queue.Empty:
                pass
            if finished:
                pull_btn.config(state="normal")
                self.refresh_status()
            else:
                win.after(200, poll_pull)

        def save():
            self.app.settings.update({"use_llm": use.get(), "ollama_url": url.get().strip(),
                                      "ollama_model": model.get().strip(), "save_chat_history": save_hist.get()})
            settings_mod.save(self.app.settings)
            win.destroy()
            self.refresh_status()
        row = tk.Frame(win, bg=T.BG)
        row.pack(fill="x", padx=20, pady=6)
        button(row, "Проверить подключение", test, primary=False).pack(side="left")
        pull_btn = button(row, "Скачать модель", pull, primary=False)
        pull_btn.pack(side="left", padx=(8, 0))
        button(row, "Сохранить", save).pack(side="right")

    def on_show(self):
        self.refresh_status()
        self.entry.focus_set()



class DashboardPage(Page):
    title = "Cyber AI"
    subtitle = "Центр защиты от фишинга и цифровых угроз. Выберите, что хотите проверить."

    def __init__(self, app):
        super().__init__(app)
        lang = app.settings.get("language", "ru")
        hero = tk.Frame(self, bg=T.CARD, highlightthickness=1, highlightbackground=T.BORDER)
        hero.pack(fill="x", padx=28, pady=(2, 18))
        tk.Label(hero, text="⌁", bg=T.CARD, fg=T.TEAL,
                 font=(T.FONT, 30, "bold")).pack(anchor="w", padx=22, pady=(12, 0))
        tk.Label(hero, text=tr("Ваша цифровая безопасность — под контролем", lang),
                 bg=T.CARD, fg=T.FG, font=(T.FONT, 16, "bold"),
                 anchor="w").pack(fill="x", padx=22, pady=(0, 5))
        hero_desc = tk.Label(
            hero, text=tr("Проверяйте подозрительные ссылки, сообщения и номера. Анализ выполняется локально.", lang),
            bg=T.CARD, fg=T.MUTED, font=T.F_BASE, anchor="w", justify="left", wraplength=760
        )
        hero_desc.pack(fill="x", padx=22, pady=(0, 16))
        hero.bind("<Configure>", lambda e: hero_desc.config(wraplength=max(240, e.width - 48)))

        tk.Label(self, text=tr("БЫСТРЫЙ ДОСТУП", lang), bg=T.BG, fg=T.MUTED,
                 font=(T.FONT, 9, "bold"), anchor="w").pack(fill="x", padx=28, pady=(0, 10))
        grid = tk.Frame(self, bg=T.BG)
        grid.pack(fill="both", expand=True, padx=28)
        cards = [
            ("↗", "Проверить ссылку", "Оценить адрес сайта и признаки фишинга", "url", T.ACCENT),
            ("✉", "Анализ текста", "Проверить SMS, письмо или сообщение", "text", T.TEAL),
            ("⌕", "Проверить телефон", "Узнать формат номера и возможные риски", "phone", T.WARN),
            ("✦", "ИИ-помощник", "Получить объяснение и рекомендации", "chat", T.OK),
        ]
        for i, (symbol, title, desc, key, color) in enumerate(cards):
            card = tk.Frame(grid, bg=T.CARD, highlightthickness=1,
                            highlightbackground=T.BORDER, cursor="hand2", height=174)
            card.grid(row=i//2, column=i%2, sticky="nsew",
                      padx=(0 if i%2==0 else 9, 9 if i%2==0 else 0), pady=(0, 12))
            card.pack_propagate(False)
            icon = tk.Label(card, text=symbol, bg=T.CARD, fg=color,
                            font=(T.FONT, 22, "bold"))
            icon.pack(anchor="w", padx=18, pady=(14, 5))
            heading = tk.Label(card, text=tr(title, lang), bg=T.CARD, fg=T.FG,
                               font=T.F_H2, anchor="w", justify="left")
            heading.pack(fill="x", padx=18, pady=(0, 5))
            description = tk.Label(card, text=tr(desc, lang), bg=T.CARD, fg=T.MUTED,
                                   font=T.F_SMALL, anchor="w", justify="left", wraplength=380)
            description.pack(fill="x", padx=18, pady=(0, 12), anchor="w")

            def resize_card(event, label=description):
                label.config(wraplength=max(180, event.width - 40))
            card.bind("<Configure>", resize_card)
            for widget in (card, icon, heading, description):
                widget.bind("<Button-1>", lambda e, k=key: self.app.show(k))
                widget.bind("<Enter>", lambda e, w=card: w.config(bg=T.CARD_ALT, highlightbackground=T.ACCENT))
                widget.bind("<Leave>", lambda e, w=card: w.config(bg=T.CARD, highlightbackground=T.BORDER))
        grid.grid_columnconfigure(0, weight=1, uniform="cards")
        grid.grid_columnconfigure(1, weight=1, uniform="cards")
        grid.grid_rowconfigure(0, weight=1, minsize=174)
        grid.grid_rowconfigure(1, weight=1, minsize=174)

        footer = tk.Frame(self, bg=T.SIDE, highlightthickness=1, highlightbackground=T.BORDER)
        footer.pack(fill="x", padx=28, pady=(0, 18))
        tk.Label(footer, text=tr("●  ЛОКАЛЬНЫЙ АНАЛИЗ", lang), bg=T.SIDE, fg=T.OK,
                 font=(T.FONT, 9, "bold")).pack(side="left", padx=16, pady=12)
        tk.Label(footer, text=tr("Данные остаются на вашем компьютере", lang), bg=T.SIDE,
                 fg=T.MUTED, font=T.F_SMALL).pack(side="left", padx=8)


class HistoryPage(Page):
    title = "История проверок"
    subtitle = "Всё хранится только на вашем компьютере (папка user_data)."
    KINDS = [("Все", None), ("Ссылки", "url"), ("Текст", "text"), ("Телефоны", "phone"), ("Чат", "chat")]

    def __init__(self, app):
        super().__init__(app)
        bar = tk.Frame(self, bg=T.BG)
        bar.pack(fill="x", padx=28)
        self.kind = ttk.Combobox(bar, values=[tr(k, self.app.settings.get("language", "ru")) for k, _ in self.KINDS], state="readonly", width=12, font=T.F_BASE)
        self.kind.current(0)
        self.kind.pack(side="left")
        self.kind.bind("<<ComboboxSelected>>", lambda e: self.refresh())
        self.q = tk.StringVar()
        self.q.trace_add("write", lambda *a: self.refresh())
        entry(bar, self.q).pack(side="left", fill="x", expand=True, ipady=5, padx=10)
        button(bar, "Удалить", self.delete, primary=False).pack(side="left")
        button(bar, "Очистить всё", self.clear, primary=False).pack(side="left", padx=6)
        button(bar, "Экспорт CSV", self.export, primary=False).pack(side="left")

        style = ttk.Style()
        style.configure("Treeview", background=T.CARD, fieldbackground=T.CARD, foreground=T.FG, rowheight=26,
                        borderwidth=0, font=T.F_BASE)
        style.configure("Treeview.Heading", background=T.SIDE, foreground=T.MUTED, relief="flat", font=T.F_BOLD)
        style.map("Treeview", background=[("selected", T.ACCENT)], foreground=[("selected", "#ffffff")])
        cols = ("ts", "kind", "score", "title", "subject")
        self.tree = ttk.Treeview(self, columns=cols, show="headings", height=10, selectmode="extended")
        for c, name, w in (("ts", "Время", 140), ("kind", "Тип", 80), ("score", "Риск", 55), ("title", "Вердикт", 230), ("subject", "Что проверяли", 300)):
            self.tree.heading(c, text=tr(name, self.app.settings.get("language", "ru")))
            self.tree.column(c, width=w, anchor="w")
        self.tree.pack(fill="both", expand=True, padx=28, pady=(12, 8))
        for lvl, col in T.LEVEL_COLORS.items():
            self.tree.tag_configure(lvl, foreground=col)
        self.tree.bind("<<TreeviewSelect>>", self.show_details)

        self.details = tk.Text(self, height=7, relief="flat", bg=T.CARD, fg=T.FG, font=T.F_BASE, wrap="word",
                               highlightthickness=1, highlightbackground=T.BORDER, bd=0, padx=12, pady=8, cursor="arrow")
        self.details.pack(fill="x", padx=28, pady=(0, 18))
        self.details.config(state="disabled")
        self.rows = {}

    def _kind_value(self):
        return self.KINDS[self.kind.current()][1]

    def refresh(self):
        self.tree.delete(*self.tree.get_children())
        self.rows = {}
        for (rid, ts, kind, subject, score, level, title, details) in self.app.history.list(self._kind_value(), self.q.get().strip() or None):
            iid = str(rid)
            self.rows[iid] = (subject, title, score, details)
            one_line = subject.replace("\n", " ")[:90]
            self.tree.insert("", "end", iid=iid, tags=(level or "info",),
                             values=(ts, tr(history_mod.KIND_NAMES.get(kind, kind), self.app.settings.get("language", "ru")), "" if kind == "chat" or score is None else "%d %%" % score, title, one_line))
        self._set_details("")

    def _set_details(self, text):
        self.details.config(state="normal")
        self.details.delete("1.0", "end")
        self.details.insert("1.0", text)
        self.details.config(state="disabled")

    def show_details(self, _e=None):
        sel = self.tree.selection()
        if not sel:
            return
        subject, title, score, details = self.rows[sel[0]]
        try:
            d = json.loads(details)
        except Exception:
            d = {}
        lines = [subject, "", title]
        for sev, text in d.get("reasons") or []:
            lines.append("%s %s" % (T.SEV_MARK.get(sev, "•"), text))
        self._set_details("\n".join(lines))

    def delete(self):
        sel = self.tree.selection()
        if sel:
            self.app.history.delete([int(i) for i in sel])
            self.refresh()

    def clear(self):
        if messagebox.askyesno(APP_NAME, "Удалить всю историю проверок?"):
            self.app.history.clear()
            self.refresh()

    def export(self):
        path = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV", "*.csv")], initialfile="cyber_ai_history.csv")
        if path:
            n = self.app.history.export_csv(path)
            messagebox.showinfo(APP_NAME, "Сохранено записей: %d" % n)

    def on_show(self):
        self.refresh()


# ------------------------------------------------------------------ окно
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(APP_NAME)
        self.geometry("1180x800")
        self.minsize(980, 680)
        self.configure(bg=T.BG)
        try:
            style = ttk.Style()
            style.theme_use("clam")
            style.configure("TCombobox", fieldbackground=T.CARD_ALT, background=T.CARD_ALT,
                            foreground=T.FG, arrowcolor=T.MUTED, bordercolor=T.BORDER,
                            lightcolor=T.BORDER, darkcolor=T.BORDER, padding=6)
            style.map("TCombobox", fieldbackground=[("readonly", T.CARD_ALT)],
                      foreground=[("readonly", T.FG)])
        except tk.TclError:
            pass
        self.settings = settings_mod.load()
        global ACTIVE_LANGUAGE
        ACTIVE_LANGUAGE = self.settings.get("language", "ru")
        self.history = history_mod.History()
        install_clipboard(self)

        shell = tk.Frame(self, bg=T.BG)
        shell.pack(fill="both", expand=True)
        scale = max(1.0, self.winfo_fpixels("1i") / 96.0)      # масштаб экрана Windows (100 %, 125 %, 150 %…)
        side = tk.Frame(shell, bg=T.SIDE, width=int(262 * scale), highlightthickness=0)
        side.pack(side="left", fill="y")
        side.pack_propagate(False)
        brand = tk.Frame(side, bg=T.SIDE)
        brand.pack(fill="x", padx=20, pady=(25, 25))
        mark = tk.Label(brand, text="C", bg=T.ACCENT, fg="#ffffff", font=(T.FONT, 16, "bold"),
                        width=2, height=1)
        mark.pack(side="left", padx=(0, 10))
        brand_text = tk.Frame(brand, bg=T.SIDE)
        brand_text.pack(side="left")
        tk.Label(brand_text, text="Cyber AI", bg=T.SIDE, fg=T.FG,
                 font=(T.FONT, 16, "bold")).pack(anchor="w")
        tk.Label(brand_text, text="SECURITY WORKSPACE", bg=T.SIDE, fg=T.MUTED,
                 font=(T.FONT, 7, "bold")).pack(anchor="w", pady=(1, 0))

        tk.Label(side, text=tr("РАБОЧЕЕ ПРОСТРАНСТВО", ACTIVE_LANGUAGE), bg=T.SIDE, fg=T.MUTED,
                 font=(T.FONT, 8, "bold"), anchor="w").pack(fill="x", padx=21, pady=(0, 9))
        self.content = tk.Frame(shell, bg=T.BG)
        self.content.pack(side="left", fill="both", expand=True)

        self.pages = {}
        self.nav = {}
        nav_items = (("home", "Обзор", DashboardPage, "⌂"), ("url", "Проверка ссылок", UrlPage, "↗"),
                     ("text", "Анализ текста", TextPage, "✉"), ("phone", "Проверка телефона", PhonePage, "⌕"),
                     ("chat", "ИИ-помощник", ChatPage, "✦"), ("history", "История проверок", HistoryPage, "◷"))
        for key, name, cls, glyph in nav_items:
            self.pages[key] = cls(self)
            lb = tk.Label(side, text=f"  {glyph}   {tr(name, ACTIVE_LANGUAGE)}", anchor="w",
                          bg=T.SIDE, fg=T.MUTED, font=(T.FONT, 10), cursor="hand2", padx=12, pady=12)
            lb.pack(fill="x", padx=10, pady=2)
            lb.bind("<Button-1>", lambda e, k=key: self.show(k))
            lb.bind("<Enter>", lambda e, k=key: self.nav[k].config(bg=T.CARD_ALT))
            lb.bind("<Leave>", lambda e, k=key: self.nav[k].config(bg=T.CARD if self.current == k else T.SIDE))
            self.nav[key] = lb

        bottom = tk.Frame(side, bg=T.SIDE)
        bottom.pack(side="bottom", fill="x", padx=20, pady=18)
        tk.Label(bottom, text=tr("ЯЗЫК ИНТЕРФЕЙСА", ACTIVE_LANGUAGE), bg=T.SIDE, fg=T.MUTED,
                 font=(T.FONT, 8, "bold")).pack(anchor="w", pady=(0, 6))
        self.ui_lang = tk.StringVar(value="English" if ACTIVE_LANGUAGE == "en" else "Русский")
        lang_select = ttk.Combobox(bottom, textvariable=self.ui_lang, values=["Русский", "English"],
                                   state="readonly", width=17)
        lang_select.pack(anchor="w", fill="x")
        lang_select.bind("<<ComboboxSelected>>", self.change_language)
        self.model_label = tk.Label(bottom, text="", bg=T.SIDE, fg=T.MUTED, font=T.F_SMALL,
                                    wraplength=185, justify="left")
        self.model_label.pack(anchor="w", pady=(14, 0))
        self.current = None
        self.show("home")
        self.after(200, self.check_models)

    def change_language(self, _event=None):
        self.settings["language"] = "en" if self.ui_lang.get() == "English" else "ru"
        settings_mod.save(self.settings)
        # Пересоздаём интерфейс, чтобы все подписи и страницы сразу сменили язык.
        self.after(80, self._restart)

    def _restart(self):
        self.destroy()
        run()

    def show(self, key):
        if self.current:
            self.pages[self.current].pack_forget()
            self.nav[self.current].config(bg=T.SIDE, fg=T.MUTED)
        self.current = key
        self.nav[key].config(bg=T.CARD, fg=T.FG)
        self.pages[key].pack(fill="both", expand=True)
        self.pages[key].on_show()

    def log(self, result):
        try:
            self.history.add(result)
        except Exception:
            pass

    # ---- модель нейросети
    def check_models(self):
        ready = models.get(url_checker.MODEL_NAME, url_checker.N_FEATURES) and models.get(text_analyzer.MODEL_NAME, text_analyzer.N_FEATURES)
        if ready:
            self.model_label.config(text=tr("●  Нейросеть загружена", self.settings.get("language", "ru")), fg=T.OK)
            return
        self.model_label.config(text=tr("●  Обучение нейросети…", self.settings.get("language", "ru")), fg=T.WARN)
        out = __import__("os").path.join(user_dir(), "model")

        def work():
            try:
                trainer.train_all(out, log=lambda *_: None)
                self.after(0, lambda: self.model_label.config(text=tr("●  Нейросеть обучена", self.settings.get("language", "ru")), fg=T.OK))
            except Exception as e:
                self.after(0, lambda: self.model_label.config(text=tr("●  Ошибка обучения: %s", self.settings.get("language", "ru")) % e, fg=T.DANGER))
        threading.Thread(target=work, daemon=True).start()


def run():
    App().mainloop()
