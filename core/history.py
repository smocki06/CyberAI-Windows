# -*- coding: utf-8 -*-
"""История проверок (SQLite, файл user_data/history.db)."""
import csv
import json
import os
import sqlite3
import datetime

from .paths import user_dir

KIND_NAMES = {"url": "Ссылка", "text": "Текст", "phone": "Телефон", "chat": "Чат"}


class History:
    def __init__(self):
        self.path = os.path.join(user_dir(), "history.db")
        self.db = sqlite3.connect(self.path)
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS history ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, kind TEXT, subject TEXT, "
            "score INTEGER, level TEXT, title TEXT, details TEXT)"
        )
        self.db.commit()

    def add(self, result):
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        d = result.to_dict() if hasattr(result, "to_dict") else result
        extra = dict(d.get("extra") or {})
        extra.pop("spans", None)  # подсветка нужна только на экране
        details = {"reasons": d.get("reasons"), "advice": d.get("advice"), "extra": extra}
        self.db.execute(
            "INSERT INTO history (ts, kind, subject, score, level, title, details) VALUES (?,?,?,?,?,?,?)",
            (ts, d["kind"], d["subject"], d.get("score"), d.get("level"), d.get("title"),
             json.dumps(details, ensure_ascii=False)),
        )
        self.db.commit()

    def list(self, kind=None, query=None, limit=500):
        sql = "SELECT id, ts, kind, subject, score, level, title, details FROM history"
        cond, args = [], []
        if kind:
            cond.append("kind = ?")
            args.append(kind)
        if query:
            cond.append("subject LIKE ?")
            args.append("%" + query + "%")
        if cond:
            sql += " WHERE " + " AND ".join(cond)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(limit)
        return self.db.execute(sql, args).fetchall()

    def delete(self, ids):
        self.db.executemany("DELETE FROM history WHERE id = ?", [(i,) for i in ids])
        self.db.commit()

    def clear(self):
        self.db.execute("DELETE FROM history")
        self.db.commit()

    def export_csv(self, path):
        rows = self.list(limit=100000)
        with open(path, "w", encoding="utf-8-sig", newline="") as f:
            w = csv.writer(f, delimiter=";")
            w.writerow(["Время", "Тип", "Что проверяли", "Риск", "Вердикт"])
            for _id, ts, kind, subject, score, level, title, _d in rows:
                w.writerow([ts, KIND_NAMES.get(kind, kind), subject, "" if score is None else score, title])
        return len(rows)
