# -*- coding: utf-8 -*-
"""Обучение (или дообучение) локальной нейросети Cyber AI.

Примеры:
    python train_model.py                       # демонстрационные данные -> user_data/model
    python train_model.py --url-csv urls.csv    # ваши ссылки: строки вида  http://site.xyz/login,1
    python train_model.py --text-csv texts.csv  # ваши тексты:  "Ваша карта заблокирована...",1
Метка: 1 — фишинг/мошенничество, 0 — нормально.
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from core import trainer  # noqa: E402
from core.paths import user_dir  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url-csv", help="CSV со ссылками и метками 0/1")
    ap.add_argument("--text-csv", help="CSV с текстами и метками 0/1")
    ap.add_argument("--out", default=os.path.join(user_dir(), "model"), help="куда сохранить модель")
    a = ap.parse_args()
    trainer.train_all(a.out, a.url_csv, a.text_csv)
    print("Готово. Модель сохранена в:", a.out)


if __name__ == "__main__":
    main()
