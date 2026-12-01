# -*- coding: utf-8 -*-
"""Небольшие повторно используемые виджеты."""
import tkinter as tk

from . import theme as T
from .i18n import tr

def _lang():
    try:
        from . import app as app_mod
        return getattr(app_mod, "ACTIVE_LANGUAGE", "ru")
    except Exception:
        return "ru"


def button(parent, text, command, primary=True, width=None):
    bg = T.ACCENT if primary else T.CARD_ALT
    hover = T.ACCENT_HOVER if primary else T.BORDER
    b = tk.Button(parent, text=tr(text, _lang()), command=command, relief="flat", bd=0, cursor="hand2",
                  bg=bg, fg="#ffffff" if primary else T.FG, activebackground=hover, activeforeground="#ffffff",
                  font=T.F_BOLD, padx=17, pady=9, width=width or 0, highlightthickness=0)
    b.bind("<Enter>", lambda e: b.config(bg=hover))
    b.bind("<Leave>", lambda e: b.config(bg=bg))
    return b


def entry(parent, textvariable=None):
    return tk.Entry(parent, textvariable=textvariable, relief="flat", bg=T.CARD_ALT, fg=T.FG,
                    insertbackground=T.TEAL, font=T.F_INPUT, highlightthickness=1,
                    highlightbackground=T.BORDER, highlightcolor=T.ACCENT, bd=0)


def text_box(parent, height=8, **kw):
    return tk.Text(parent, height=height, relief="flat", bg=T.CARD_ALT, fg=T.FG, insertbackground=T.TEAL,
                   font=T.F_INPUT, wrap="word", highlightthickness=1, highlightbackground=T.BORDER,
                   highlightcolor=T.ACCENT, bd=0, padx=14, pady=12, **kw)


def label(parent, text, font=None, fg=None, **kw):
    return tk.Label(parent, text=tr(text, _lang()), bg=kw.pop("bg", T.BG), fg=fg or T.FG, font=font or T.F_BASE, **kw)


class ResultCard(tk.Frame):
    """Карточка результата: вердикт, шкала риска, причины, советы."""

    def __init__(self, master, on_blacklist=None):
        super().__init__(master, bg=T.CARD, highlightthickness=1, highlightbackground=T.BORDER,
                         bd=0)
        self.on_blacklist = on_blacklist
        self._score, self._color = 0, T.MUTED
        self._result = None

        top = tk.Frame(self, bg=T.CARD)
        top.pack(fill="x", padx=16, pady=(14, 4))
        self.head = tk.Label(top, text=tr("Результат появится здесь", _lang()), font=T.F_H2, bg=T.CARD, fg=T.MUTED, anchor="w")
        self.head.pack(side="left")
        self.pct = tk.Label(top, text="", font=(T.FONT, 26, "bold"), bg=T.CARD, fg=T.MUTED)
        self.pct.pack(side="right", padx=(10, 0))
        self.btn_black = button(top, "В чёрный список", self._blacklist, primary=False)
        self.sub = tk.Label(self, text="", font=T.F_BASE, bg=T.CARD, fg=T.MUTED, anchor="w")
        self.sub.pack(fill="x", padx=16)
        self.bar = tk.Canvas(self, height=8, bg=T.BORDER, highlightthickness=0)
        self.bar.pack(fill="x", padx=16, pady=(8, 8))
        self.bar.bind("<Configure>", lambda e: self._draw_bar())

        self.body = tk.Text(self, height=10, relief="flat", bg=T.CARD, fg=T.FG, font=T.F_BASE, wrap="word",
                            highlightthickness=0, bd=0, padx=16, pady=4, cursor="arrow")
        self.body.pack(fill="both", expand=True)
        for sev, col in T.SEV_COLORS.items():
            self.body.tag_configure(sev, foreground=col)
        self.body.tag_configure("h", font=T.F_BOLD, foreground=T.FG, spacing1=10, spacing3=2)
        self.body.tag_configure("muted", foreground=T.MUTED, font=T.F_SMALL)
        self.body.config(state="disabled")
        self.note = tk.Label(self, text="", font=T.F_SMALL, bg=T.CARD, fg=T.MUTED, anchor="w", justify="left", wraplength=640)
        self.note.pack(fill="x", padx=16, pady=(0, 12))

    def _draw_bar(self):
        self.bar.delete("all")
        w = max(1, self.bar.winfo_width())
        self.bar.create_rectangle(0, 0, int(w * self._score / 100), 8, fill=self._color, width=0)

    def _blacklist(self):
        if self.on_blacklist and self._result is not None:
            self.on_blacklist(self._result)
            self.btn_black.config(text=tr("Добавлено ✔", _lang()), state="disabled")

    def show(self, res):
        self._result = res
        color = T.LEVEL_COLORS.get(res.level, T.MUTED)
        self._score, self._color = (res.score if res.level != "info" else 0), color
        self.head.config(text=tr(res.title, _lang()), fg=color)
        self.pct.config(text=("%d %%" % res.score) if res.level != "info" else "", fg=color)
        label_key = {"url": "Риск фишинга: %d %%", "text": "Риск мошенничества: %d %%"}.get(res.kind, "Риск: %d %%")
        self.sub.config(text=(tr(label_key, _lang()) % res.score) if res.level != "info" else "")
        self._draw_bar()
        self.body.config(state="normal")
        self.body.delete("1.0", "end")
        for sev, text in res.reasons:
            self.body.insert("end", T.SEV_MARK.get(sev, "•") + "  ", sev)
            self.body.insert("end", text + "\n")
        if res.advice:
            self.body.insert("end", "Что делать\n", "h")
            for a in res.advice:
                self.body.insert("end", "–  " + a + "\n")
        self.body.config(state="disabled")
        self.note.config(text=res.extra.get("note", ""))
        if res.kind in ("url", "phone") and res.level in ("warn", "danger"):
            self.btn_black.config(text=tr("В чёрный список", _lang()), state="normal")
            self.btn_black.pack(side="right")
        else:
            self.btn_black.pack_forget()


# ---------------------------------------------------------------- буфер обмена
def install_clipboard(root):
    """Ctrl+C / Ctrl+V / Ctrl+X / Ctrl+A работают в любой раскладке (в том числе русской),
    плюс контекстное меню по правой кнопке мыши."""
    CLASSES = ("Entry", "Text", "TEntry")
    LATIN = ("v", "c", "x", "a")
    ACTIONS = {86: "<<Paste>>", 67: "<<Copy>>", 88: "<<Cut>>"}   # коды клавиш Windows: V, C, X

    def select_all(w):
        if w.winfo_class() == "Text":
            w.tag_add("sel", "1.0", "end-1c")
        else:
            w.select_range(0, "end")
            w.icursor("end")

    def on_ctrl_key(e):
        w = e.widget
        if w.winfo_class() not in CLASSES:
            return None
        if e.keycode == 65:                      # Ctrl+A — выделить всё
            select_all(w)
            return "break"
        action = ACTIONS.get(e.keycode)
        if action and str(e.keysym).lower() not in LATIN:   # в латинской раскладке Tk справляется сам
            w.event_generate(action)
            return "break"
        return None

    def on_click(e):
        if e.widget.winfo_class() in CLASSES:
            e.widget.focus_set()                 # чтобы Ctrl+C работал и в полях только для чтения

    menu = tk.Menu(root, tearoff=0, bg=T.CARD, fg=T.FG, activebackground=T.ACCENT, activeforeground="#ffffff", bd=0)
    target = {}

    def popup(e):
        w = e.widget
        if w.winfo_class() not in CLASSES:
            return
        w.focus_set()
        target["w"] = w
        menu.delete(0, "end")
        menu.add_command(label=tr("Вырезать", _lang()), command=lambda: w.event_generate("<<Cut>>"))
        menu.add_command(label=tr("Копировать", _lang()), command=lambda: w.event_generate("<<Copy>>"))
        menu.add_command(label=tr("Вставить", _lang()), command=lambda: w.event_generate("<<Paste>>"))
        menu.add_separator()
        menu.add_command(label=tr("Выделить всё", _lang()), command=lambda: select_all(w))
        menu.tk_popup(e.x_root, e.y_root)

    root.bind_all("<Control-KeyPress>", on_ctrl_key)
    root.bind_all("<Button-1>", on_click, add="+")
    root.bind_all("<Button-3>", popup)
