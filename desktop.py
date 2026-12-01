# -*- coding: utf-8 -*-
"""Cyber AI desktop shell: HTML UI hosted in a native Windows window."""
from __future__ import annotations

import os
import sys
import logging
import ctypes
from pathlib import Path

import webview

APP_NAME = "Cyber AI"


def resource_path(relative: str) -> Path:
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return base / relative


class DesktopAPI:
    def save_file(self, suggested_name: str, content: str, mime: str = "text/plain;charset=utf-8") -> bool:
        window = webview.windows[0]
        path = window.create_file_dialog(
            webview.SAVE_DIALOG,
            save_filename=os.path.basename(suggested_name) or "report.txt",
            file_types=("All files (*.*)",),
        )
        if not path:
            return False
        target = path[0] if isinstance(path, (tuple, list)) else path
        encoding = "utf-8-sig" if "csv" in mime.lower() else "utf-8"
        Path(target).write_text(content, encoding=encoding)
        return True


def main() -> None:
    html = resource_path("assets/CyberAI.html")
    if not html.is_file():
        raise FileNotFoundError(f"Не найден интерфейс: {html}")
    # Persist WebView localStorage in the user's profile, not in the install folder.
    data_dir = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "CyberAI" / "WebView"
    data_dir.mkdir(parents=True, exist_ok=True)
    api = DesktopAPI()
    webview.create_window(
        APP_NAME,
        html.as_uri(),
        js_api=api,
        width=1360,
        height=900,
        min_size=(960, 640),
        background_color="#0b1020",
        text_select=True,
    )
    webview.start(storage_path=str(data_dir), private_mode=False, debug=False)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        log_dir = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "CyberAI"
        log_dir.mkdir(parents=True, exist_ok=True)
        logging.basicConfig(filename=str(log_dir / "startup.log"), level=logging.ERROR)
        logging.exception("Application startup failed")
        ctypes.windll.user32.MessageBoxW(0, "Не удалось запустить Cyber AI. Подробности сохранены в " + str(log_dir / "startup.log"), APP_NAME, 16)

