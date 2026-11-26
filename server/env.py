"""运行环境探测：hashcat、rar2john/John、WinRAR、GPU 设备。

只依赖标准库。探测结果会缓存，可通过 refresh() 强制重扫。
"""
from __future__ import annotations

import glob
import os
import re
import shutil
import subprocess
import threading

IS_WIN = os.name == "nt"


def run_capture(cmd, timeout=20):
    """执行命令并合并 stdout/stderr，异常时返回 (-1, 错误信息)。"""
    try:
        kwargs = dict(
            capture_output=True,
            text=True,
            timeout=timeout,
            encoding="utf-8",
            errors="replace",
        )
        if IS_WIN:
            kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
        proc = subprocess.run(cmd, **kwargs)
        return proc.returncode, (proc.stdout or "") + (proc.stderr or "")
    except FileNotFoundError:
        return -1, "未找到可执行文件: %s" % cmd[0]
    except subprocess.TimeoutExpired:
        return -1, "命令超时: %s" % " ".join(cmd[:2])
    except Exception as exc:  # noqa: BLE001
        return -1, str(exc)


def _candidates():
    """常见的 hashcat / John 安装位置（Windows 便携版居多）。"""
    home = os.path.expanduser("~")
    roots = [
        r"C:\hashcat",
        r"C:\Tools\hashcat",
        r"C:\Program Files\hashcat",
        r"C:\Program Files (x86)\hashcat",
        os.path.join(home, "hashcat"),
        os.path.join(home, "Downloads"),
        os.path.join(home, "Desktop"),
        os.path.join(home, "Documents"),
        os.path.join(home, "tools"),
        os.path.join(home, "scoop", "apps", "hashcat", "current"),
        r"C:\ProgramData\chocolatey\bin",
    ]
    hc, john = [], []
    for root in roots:
        if not os.path.isdir(root):
            continue
        hc += glob.glob(os.path.join(root, "hashcat*.exe"))
        hc += glob.glob(os.path.join(root, "**", "hashcat.exe"), recursive=True)
        john += glob.glob(os.path.join(root, "**", "rar2john.exe"), recursive=True)
        john += glob.glob(os.path.join(root, "**", "run", "rar2john.exe"), recursive=True)
    return hc, john


def find_hashcat():
    for name in ("hashcat", "hashcat.exe"):
        p = shutil.which(name)
        if p:
            return p
    hc, _ = _candidates()
    exe = [p for p in hc if os.path.basename(p).lower() == "hashcat.exe"]
    if exe:
        return sorted(exe, key=len)[0]
    for cfg in (os.path.join(os.path.expanduser("~"), ".rar5rec", "config.json"),):
        if os.path.isfile(cfg):
            try:
                import json

                with open(cfg, "r", encoding="utf-8") as fh:
                    saved = json.load(fh).get("hashcat_path")
                if saved and os.path.isfile(saved):
                    return saved
            except Exception:  # noqa: BLE001
                pass
    return None


def find_rar2john():
    for name in ("rar2john", "rar2john.exe"):
        p = shutil.which(name)
        if p:
            return p
    _, john = _candidates()
    if john:
        return sorted(john, key=len)[0]
    for guess in (
        r"C:\Program Files\John the Ripper\run\rar2john.exe",
        r"C:\Program Files (x86)\John the Ripper\run\rar2john.exe",
        r"C:\john\run\rar2john.exe",
        r"C:\john-the-ripper\run\rar2john.exe",
    ):
        if os.path.isfile(guess):
            return guess
    return None


def find_unrar():
    for guess in (
        r"C:\Program Files\WinRAR\UnRAR.exe",
        r"C:\Program Files\WinRAR\Rar.exe",
        r"C:\Program Files (x86)\WinRAR\UnRAR.exe",
        r"C:\Program Files (x86)\WinRAR\Rar.exe",
    ):
        if os.path.isfile(guess):
            return guess
    for name in ("unrar", "rar", "7z", "7za"):
        p = shutil.which(name)
        if p:
            return p
    return None


def parse_hashcat_devices(text):
    """从 `hashcat -I` 文本里解析出后端设备列表。"""
    devices = []
    blocks = re.split(r"Backend Device ID\s*#\d+", text)
    for block in blocks[1:]:
        dtype = re.search(r"Type\s*\.*\s*:\s*(\S+)", block)
        name = re.search(r"Name\s*\.*\s*:\s*(.+)", block)
        if not name:
            continue
        devices.append(
            {
                "type": (dtype.group(1) if dtype else "?").upper(),
                "name": name.group(1).strip(),
            }
        )
    return devices


def detect_gpu():
    """优先用 nvidia-smi，其次尝试 hashcat -I。"""
    info = {"name": None, "source": None, "devices": []}
    code, out = run_capture(
        [
            "nvidia-smi",
            "--query-gpu=name,memory.total,driver_version",
            "--format=csv,noheader",
        ],
        timeout=10,
    )
    if code == 0 and out.strip():
        first = out.strip().splitlines()[0].split(",")
        info["name"] = first[0].strip()
        info["source"] = "nvidia-smi"
        info["devices"] = [{"type": "GPU", "name": first[0].strip()}]
        return info
    return info


class Environment:
    def __init__(self):
        self._lock = threading.Lock()
        self.data = {"ready": False, "probing": False}

    def probe(self, hashcat_path=None, rar2john_path=None):
        with self._lock:
            self.data = {"ready": False, "probing": True}

        hc = hashcat_path or find_hashcat()
        r2j = rar2john_path or find_rar2john()
        unrar = find_unrar()

        hc_version = None
        hc_ok = False
        status_json = False
        devices = []
        if hc and os.path.isfile(hc):
            code, out = run_capture([hc, "--version"], timeout=20)
            if code == 0:
                m = re.search(r"v(\d+\.\d+\.\d+)", out)
                hc_version = m.group(1) if m else out.strip().splitlines()[0][:40]
                hc_ok = True
            code2, out2 = run_capture([hc, "-I"], timeout=45)
            if code2 == 0:
                devices = parse_hashcat_devices(out2)
            code3, out3 = run_capture([hc, "--help"], timeout=20)
            status_json = "--status-json" in out3

        gpu = detect_gpu()
        if not devices:
            devices = gpu["devices"]

        r2j_ok = bool(r2j and os.path.isfile(r2j))

        with self._lock:
            self.data = {
                "ready": True,
                "probing": False,
                "hashcat": {
                    "path": hc,
                    "ok": hc_ok,
                    "version": hc_version,
                    "status_json": status_json,
                    "devices": devices,
                },
                "rar2john": {"path": r2j, "ok": r2j_ok},
                "unrar": {"path": unrar, "ok": bool(unrar)},
                "gpu": gpu,
                "os": "windows" if IS_WIN else os.name,
            }
        return self.data

    def snapshot(self):
        with self._lock:
            return dict(self.data)


ENVIRONMENT = Environment()
