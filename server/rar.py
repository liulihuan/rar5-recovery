"""RAR 相关：用 rar2john 提取 hashcat 可用的哈希，以及破解成功后解压。"""
from __future__ import annotations

import os
import re
import subprocess

from .env import IS_WIN, run_capture
from .hashcat import MODE_RAR3_HP, MODE_RAR3_P, MODE_RAR5, strip_ansi

HASH_RE = re.compile(r"(\$rar5\$[^\s:]+|\$RAR3\$[^\s:]+)")


class RarError(Exception):
    pass


def extract_hash(rar_path, rar2john_path):
    """返回 (hash, mode, meta)。meta 说明是否加密了文件名等信息。"""
    if not rar_path or not os.path.isfile(rar_path):
        raise RarError("压缩包不存在：%s" % rar_path)
    if not rar2john_path or not os.path.isfile(rar2john_path):
        raise RarError(
            "找不到 rar2john。请安装 John the Ripper（jumbo 版），"
            "或在设置里手动指定 rar2john.exe 路径。"
        )

    code, out = run_capture([rar2john_path, rar_path], timeout=120)
    text = strip_ansi(out or "")
    matches = HASH_RE.findall(text)
    if not matches:
        # 非加密包会被 rar2john 明确提示
        if "not encrypted" in text.lower() or "no hash" in text.lower():
            raise RarError("这个压缩包似乎没有加密，不需要破解。")
        raise RarError("提取哈希失败。rar2john 输出：\n" + text.strip()[:600])

    h = matches[0].rstrip(":")
    if h.startswith("$rar5$"):
        mode, kind = MODE_RAR5, "RAR5 / AES-256"
    elif h.startswith("$RAR3$*0*"):
        mode, kind = MODE_RAR3_HP, "RAR3-hp / AES-128（加密文件名）"
    elif h.startswith("$RAR3$*1*"):
        mode, kind = MODE_RAR3_P, "RAR3-p / AES-128"
    else:
        raise RarError("无法识别的哈希格式：%s" % h[:30])

    meta = {
        "header_encrypted": h.startswith("$RAR3$*0*") or (h.startswith("$rar5$") and len(h.split("$")) > 4),
        "hash_count": len(matches),
        "preview": h[:48] + ("…" if len(h) > 48 else ""),
    }
    return h, mode, meta


def write_hash_file(hash_text, path):
    """hashcat 只需要 $rar5$... 这一段，去掉 rar2john 加的文件名前缀。"""
    text = (hash_text or "").strip()
    m = HASH_RE.search(text)
    value = m.group(1) if m else text.split(":")[-1]
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(value + "\n")
    return value


def extract_archive(archive, password, dest_dir, unrar_path):
    if not unrar_path:
        raise RarError("找不到 WinRAR 的 UnRAR.exe / Rar.exe，无法解压。")
    os.makedirs(dest_dir, exist_ok=True)
    cmd = [unrar_path, "x", "-p" + password, "-o+", "-y", archive, dest_dir + os.sep]
    try:
        kwargs = dict(capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=1800)
        if IS_WIN:
            kwargs["creationflags"] = 0x08000000
        proc = subprocess.run(cmd, **kwargs)
    except subprocess.TimeoutExpired:
        raise RarError("解压超时。") from None
    out = (proc.stdout or "") + (proc.stderr or "")
    if proc.returncode not in (0, 1):
        raise RarError("解压失败（返回码 %s）：%s" % (proc.returncode, out.strip()[:400]))
    return out.strip()
