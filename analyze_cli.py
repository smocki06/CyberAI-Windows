# -*- coding: utf-8 -*-
"""Анализ из командной строки (без окна программы).

    python analyze_cli.py "быстро скинь нам 5000 рублей"
    python analyze_cli.py "http://sber-login.xyz/verify" --json
    python analyze_cli.py "текст" --save report.md
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from core.analyzer import analyze  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("text", help="ссылка, номер телефона или текст сообщения")
    ap.add_argument("--json", action="store_true", help="вывести отчёт в JSON")
    ap.add_argument("--save", help="сохранить отчёт в файл (.md или .json)")
    a = ap.parse_args()
    rep = analyze(a.text)
    out = rep.to_json() if a.json or (a.save or "").endswith(".json") else rep.to_markdown()
    if a.save:
        with open(a.save, "w", encoding="utf-8") as f:
            f.write(out)
        print("Отчёт сохранён:", a.save)
    else:
        sys.stdout.reconfigure(encoding="utf-8") if hasattr(sys.stdout, "reconfigure") else None
        print(out)


if __name__ == "__main__":
    main()
