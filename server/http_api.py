"""本地 HTTP 服务：静态页面 + JSON API。零第三方依赖。"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import traceback
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import rar
from .env import ENVIRONMENT, IS_WIN
from .jobs import MANAGER, JobError

WEB_DIR = os.path.join(
    getattr(sys, "_MEIPASS", os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    "web",
)

MIME = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
    ".png": "image/png",
    ".woff2": "font/woff2",
}


def _powershell_dialog(kind):
    """调用 Windows 原生文件/文件夹选择框，返回绝对路径。"""
    if not IS_WIN:
        return {"path": None, "error": "当前系统不支持原生对话框，请手动输入路径。"}

    presets = {
        "rar": ("选择加密的 RAR 压缩包", "RAR 压缩包|*.rar;*.rev|所有文件|*.*"),
        "wordlist": ("选择字典文件", "文本字典|*.txt;*.dic;*.lst|所有文件|*.*"),
        "rules": ("选择 hashcat 规则文件", "规则文件|*.rule|所有文件|*.*"),
        "hashcat": ("选择 hashcat.exe", "可执行文件|*.exe|所有文件|*.*"),
        "rar2john": ("选择 rar2john.exe", "可执行文件|*.exe|所有文件|*.*"),
    }
    if kind == "dir":
        script = (
            "Add-Type -AssemblyName System.Windows.Forms | Out-Null\n"
            "$d = New-Object System.Windows.Forms.FolderBrowserDialog\n"
            "$d.Description = '选择输出文件夹'\n"
            "if ($d.ShowDialog() -eq 'OK') { Write-Output $d.SelectedPath }\n"
        )
    else:
        title, filt = presets.get(kind, presets["rar"])
        script = (
            "Add-Type -AssemblyName System.Windows.Forms | Out-Null\n"
            "$d = New-Object System.Windows.Forms.OpenFileDialog\n"
            "$d.Title = '%s'\n$d.Filter = '%s'\n"
            "if ($d.ShowDialog() -eq 'OK') { Write-Output $d.FileName }\n" % (title, filt)
        )

    try:
        proc = subprocess.run(
            ["powershell", "-STA", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
            capture_output=True,
            text=True,
            timeout=600,
            encoding="utf-8",
            errors="replace",
            creationflags=0x08000000 if IS_WIN else 0,
        )
        out = (proc.stdout or "").strip()
        return {"path": out or None}
    except Exception as exc:  # noqa: BLE001
        return {"path": None, "error": str(exc)}


class Api:
    """纯函数式接口层，方便测试。"""

    @staticmethod
    def get_env():
        return {"env": ENVIRONMENT.snapshot(), "demo": MANAGER.demo}

    @staticmethod
    def refresh_env(body):
        data = ENVIRONMENT.probe(body.get("hashcat_path"), body.get("rar2john_path"))
        return {"env": data, "demo": MANAGER.demo}

    @staticmethod
    def dialog(body):
        return _powershell_dialog(body.get("kind", "rar"))

    @staticmethod
    def extract_hash(body):
        env = ENVIRONMENT.snapshot()
        r2j = body.get("rar2john_path") or (env.get("rar2john") or {}).get("path")
        h, mode, meta = rar.extract_hash(body.get("rar_path"), r2j)
        return {"hash": h, "mode": mode, "meta": meta}

    @staticmethod
    def start_job(body):
        cfg = body.get("config") or {}
        hash_text = body.get("hash") or ""
        if not hash_text.strip():
            raise JobError("缺少哈希，请先选择压缩包并提取。")
        env = ENVIRONMENT.snapshot()
        if cfg.get("hashcat_path"):
            cfg["status_json_supported"] = bool(
                (env.get("hashcat") or {}).get("status_json")
            )
        job = MANAGER.start(cfg, hash_text)
        return {"job": job.snapshot(0)}

    @staticmethod
    def stop_job(body):
        return {"stopped": MANAGER.stop()}

    @staticmethod
    def clear_job(body):
        MANAGER.clear()
        return {"ok": True}

    @staticmethod
    def job_state(query):
        since = int(query.get("since", ["0"])[0] or 0)
        return {"job": MANAGER.snapshot(since)}

    @staticmethod
    def unrar(body):
        env = ENVIRONMENT.snapshot()
        unrar_path = body.get("unrar_path") or (env.get("unrar") or {}).get("path")
        archive = body.get("archive")
        out = rar.extract_archive(archive, body.get("password") or "", body.get("out_dir"), unrar_path)
        return {"ok": True, "out": out[-2000:]}

    @staticmethod
    def save_config(body):
        path = os.path.join(os.path.expanduser("~"), ".rar5rec", "config.json")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(body.get("config") or {}, fh, ensure_ascii=False, indent=2)
        return {"ok": True, "path": path}

    @staticmethod
    def load_config():
        path = os.path.join(os.path.expanduser("~"), ".rar5rec", "config.json")
        if os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    return {"config": json.load(fh)}
            except Exception:  # noqa: BLE001
                pass
        return {"config": {}}


ROUTES = {
    ("GET", "/api/env"): lambda b, q: Api.get_env(),
    ("POST", "/api/env/refresh"): lambda b, q: Api.refresh_env(b),
    ("POST", "/api/dialog"): lambda b, q: Api.dialog(b),
    ("POST", "/api/hash/extract"): lambda b, q: Api.extract_hash(b),
    ("POST", "/api/job/start"): lambda b, q: Api.start_job(b),
    ("POST", "/api/job/stop"): lambda b, q: Api.stop_job(b),
    ("POST", "/api/job/clear"): lambda b, q: Api.clear_job(b),
    ("GET", "/api/job"): lambda b, q: Api.job_state(q),
    ("POST", "/api/unrar"): lambda b, q: Api.unrar(b),
    ("GET", "/api/config"): lambda b, q: Api.load_config(),
    ("POST", "/api/config"): lambda b, q: Api.save_config(b),
}


class Handler(BaseHTTPRequestHandler):
    server_version = "RAR5Recovery/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # 静音访问日志
        pass

    # ---------- 工具 ----------
    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _json(self, code, payload):
        self._send(code, json.dumps(payload, ensure_ascii=False))

    def _body(self):
        length = int(self.headers.get("Content-Length") or 0)
        if not length:
            return {}
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:  # noqa: BLE001
            return {}

    def _static(self, path):
        rel = path.lstrip("/") or "index.html"
        full = os.path.normpath(os.path.join(WEB_DIR, rel))
        if not full.startswith(WEB_DIR) or not os.path.isfile(full):
            self._json(404, {"error": "not found"})
            return
        ext = os.path.splitext(full)[1].lower()
        with open(full, "rb") as fh:
            data = fh.read()
        self._send(200, data, MIME.get(ext, "application/octet-stream"))

    # ---------- 路由 ----------
    def do_GET(self):  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path.startswith("/api/"):
            fn = ROUTES.get(("GET", parsed.path))
            if not fn:
                self._json(404, {"error": "unknown api"})
                return
            try:
                self._json(200, fn({}, urllib.parse.parse_qs(parsed.query)))
            except Exception as exc:  # noqa: BLE001
                self._json(400, {"error": str(exc)})
            return
        self._static(parsed.path)

    def do_POST(self):  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        fn = ROUTES.get(("POST", parsed.path))
        if not fn:
            self._json(404, {"error": "unknown api"})
            return
        body = self._body()
        try:
            self._json(200, fn(body, urllib.parse.parse_qs(parsed.query)))
        except JobError as exc:
            self._json(400, {"error": str(exc)})
        except rar.RarError as exc:
            self._json(400, {"error": str(exc)})
        except Exception as exc:  # noqa: BLE001
            traceback.print_exc()
            self._json(500, {"error": "%s: %s" % (type(exc).__name__, exc)})


def serve(host="127.0.0.1", port=8765, demo=False):
    MANAGER.demo = demo
    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.daemon_threads = True
    return httpd


def probe_async():
    threading.Thread(target=ENVIRONMENT.probe, daemon=True).start()
