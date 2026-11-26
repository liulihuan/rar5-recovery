"""hashcat 命令行构建与实时输出解析。"""
from __future__ import annotations

import json
import re

ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

MODE_RAR5 = 13000
MODE_RAR3_HP = 12500
MODE_RAR3_P = 23700

MODE_NAMES = {
    MODE_RAR5: "RAR5 (AES-256)",
    MODE_RAR3_HP: "RAR3-hp (AES-128, 加密文件名)",
    MODE_RAR3_P: "RAR3-p (AES-128)",
}


def strip_ansi(text: str) -> str:
    return ANSI.sub("", text.replace("\x00", ""))


def mask_from_charsets(charsets, length):
    """把 ['?l','?u','?d'] 变成 -1 ?l?u?d + 掩码 ?1?1?1。"""
    custom = "".join(charsets)
    return "-1", custom, "?1" * int(length)


def mask_keyspace(charsets, length_min, length_max=None):
    """估算搜索空间大小（简单模式：每一位字符集相同）。"""
    sizes = {"?l": 26, "?u": 26, "?d": 10, "?s": len(" !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"), "?b": 256}
    pool = 0
    for cs in charsets:
        pool += sizes.get(cs, 26 if cs == "?l" else 0)
    if pool == 0:
        return 0
    lo = max(1, int(length_min))
    hi = max(lo, int(length_max or lo))
    return sum(pool ** n for n in range(lo, hi + 1))


def build_command(cfg, hash_file, potfile):
    """根据配置生成 hashcat 参数列表。

    注意 hashcat 的位置参数有顺序要求：第一个非选项参数是哈希文件，
    之后才是字典/掩码。所以选项全部前置，位置参数放最后。
    """
    hc = cfg["hashcat_path"]
    mode = str(int(cfg.get("mode", MODE_RAR5)))
    attack = cfg.get("attack", "mask")
    session = cfg.get("session") or "rar5rec"

    opts = [
        "-m",
        mode,
        "-a",
        {"mask": "3", "dict": "0", "hybrid": "6"}.get(attack, "3"),
        "--potfile-path",
        potfile,
        "--session",
        session,
        "-w",
        str(int(cfg.get("workload", 2))),
        "--status",
        "--status-timer=1",
    ]

    if cfg.get("status_json_supported"):
        opts.append("--status-json")
    if cfg.get("optimized"):
        opts.append("-O")
    if cfg.get("force"):
        opts.append("--force")

    positional = [hash_file]
    if attack == "dict":
        positional.append(cfg["wordlist"])
    elif attack == "hybrid":
        positional += [cfg["wordlist"], cfg.get("hybrid_mask") or "?d?d?d?d"]
    else:
        custom = cfg.get("custom_charset") or ""
        if custom:
            opts += ["-1", custom]
        positional.append(cfg.get("mask") or "?1?1?1?1")
        lo = cfg.get("length_min")
        hi = cfg.get("length_max")
        if cfg.get("increment") and lo and hi:
            opts += [
                "--increment",
                "--increment-min",
                str(int(lo)),
                "--increment-max",
                str(int(hi)),
            ]

    rules = (cfg.get("rules") or "").strip()
    if rules and attack in ("dict", "hybrid"):
        opts += ["-r", rules]

    return [hc] + opts + positional


def show_command(cfg, hash_file, potfile):
    hc = cfg["hashcat_path"]
    return [
        hc,
        "-m",
        str(int(cfg.get("mode", MODE_RAR5))),
        "--show",
        "--potfile-path",
        potfile,
        hash_file,
    ]


_NUM = r"([\d,]+)"
_RE_SPEED = re.compile(r"Speed\.#\d+\s*\.*\s*:\s*" + _NUM + r"\s*H/s")
_RE_SPEED_ANY = re.compile(r"Speed\.\S*\s*\.*\s*:\s*" + _NUM + r"\s*H/s")
_RE_PROGRESS = re.compile(r"Progress\s*\.*\s*:\s*" + _NUM + r"\s*/\s*" + _NUM)
_RE_RECOVERED = re.compile(r"Recovered\s*\.*\s*:\s*" + _NUM + r"\s*/\s*" + _NUM)
_RE_STATUS = re.compile(r"Status\s*\.*\s*:\s*(.+)")
_RE_ETA = re.compile(r"Time\.Estimated\s*\.*\s*:\s*(.+)")
_RE_DEVICE = re.compile(r"Name\s*\.*\s*:\s*(?:\.+\s*)?(.+)")


def _to_int(text):
    try:
        return int(str(text).replace(",", ""))
    except (TypeError, ValueError):
        return 0


def parse_status_json(line):
    """解析 hashcat>=6.2.6 的 --status-json 单行输出。"""
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        return None
    out = {}

    status_map = {3: "running", 5: "cracked", 6: "exhausted", 7: "aborted"}
    if "status" in data:
        out["status"] = status_map.get(data["status"], "running")

    prog = data.get("progress")
    if isinstance(prog, list) and len(prog) >= 2:
        out["progress_cur"] = _to_int(prog[0])
        out["progress_total"] = _to_int(prog[1])

    rec = data.get("recovered_hashes") or data.get("recovered")
    if isinstance(rec, list) and len(rec) >= 2:
        out["recovered"] = _to_int(rec[0])
        out["recovered_total"] = _to_int(rec[1])

    total_speed = 0
    for dev in data.get("devices") or []:
        sp = dev.get("speed")
        if isinstance(sp, list):
            total_speed += sum(_to_int(x) for x in sp)
        else:
            total_speed += _to_int(sp)
        name = dev.get("device_name") or dev.get("name")
        if name and "device_name" not in out:
            out["device_name"] = name
    if total_speed:
        out["speed"] = total_speed

    for key in ("time_estimated", "eta"):
        if data.get(key):
            out["eta"] = str(data[key])
    return out


def parse_status_text(line):
    """解析人类可读的 hashcat 状态行，返回 (kind, payload)。"""
    if not line or ":" not in line:
        return None
    info = {}

    m = _RE_STATUS.search(line)
    if m:
        info["status"] = m.group(1).strip().lower()
    m = _RE_SPEED.search(line) or _RE_SPEED_ANY.search(line)
    if m:
        info["speed"] = _to_int(m.group(1))
    m = _RE_PROGRESS.search(line)
    if m:
        info["progress_cur"] = _to_int(m.group(1))
        info["progress_total"] = _to_int(m.group(2))
    m = _RE_RECOVERED.search(line)
    if m:
        info["recovered"] = _to_int(m.group(1))
        info["recovered_total"] = _to_int(m.group(2))
    m = _RE_ETA.search(line)
    if m:
        info["eta"] = m.group(1).strip()
    if "Guess.Mask" in line and ":" in line:
        info["mask"] = line.split(":", 1)[1].strip()
    return info or None


def parse_show_output(text):
    """从 `hashcat --show` 输出里取出密码：hash:password。"""
    for raw in (text or "").splitlines():
        line = strip_ansi(raw).strip()
        # 形如 $rar5$16$...:MyPassword（哈希本身不含冒号）
        if not line or ":" not in line:
            continue
        if line.startswith("$rar5$") or line.startswith("$RAR3$"):
            return line.split(":", 1)[1]
    return None
