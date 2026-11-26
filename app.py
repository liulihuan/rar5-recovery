#!/usr/bin/env python3
"""RAR5 Recovery Console —— 本机图形界面入口。

用法:
    python app.py                # 启动界面（自动打开浏览器）
    python app.py --demo         # 无 hashcat 时的界面演示模式
    python app.py --check        # 只做环境自检并打印结果
    python app.py --port 9000    # 指定端口
"""
from __future__ import annotations

import argparse
import socket
import sys
import threading
import time
import webbrowser

from server.env import ENVIRONMENT, IS_WIN
from server.http_api import serve

BANNER = r"""
  ____    _    ____  _____     ____                       _
 |  _ \  / \  |  _ \|___ /    |  _ \ ___  ___ _____   __(_)_   _ _ __ ___
 | |_) |/ _ \ | |_) | |_ \    | |_) / _ \/ __/ _ \ \ / /| | | | | '__/ _ \
 |  _ < / ___ \|  _ < ___) |   |  _ <  __/ (_| (_) \ V / | | |_| | | |  __/
 |_| \_/_/   \_\_| \_\____/    |_| \_\___|\___\___/ \_/  |_|\__,_|_|  \___|
"""


def _force_utf8_pipes():
    """输出被重定向到管道/文件时，Windows 会回退到 GBK，导致中文乱码。"""
    if not IS_WIN:
        return
    try:
        if not sys.stdout.isatty():
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        if not sys.stderr.isatty():
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        pass


def find_port(host, start, tries=12):
    for offset in range(tries):
        port = start + offset
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind((host, port))
                return port
            except OSError:
                continue
    raise SystemExit("端口 %s-%s 都被占用了，请用 --port 指定其它端口。" % (start, start + tries))


def cmd_check():
    print(BANNER)
    print("正在探测环境……\n")
    env = ENVIRONMENT.probe()
    hc = env["hashcat"]
    r2j = env["rar2john"]
    unrar = env["unrar"]

    def mark(ok):
        return "[ OK ]" if ok else "[FAIL]"

    print("%s hashcat      : %s%s" % (mark(hc["ok"]), hc["path"] or "未找到",
                                      "  (v%s)" % hc["version"] if hc["version"] else ""))
    print("%s rar2john     : %s" % (mark(r2j["ok"]), r2j["path"] or "未找到"))
    print("%s 解压工具      : %s" % (mark(unrar["ok"]), unrar["path"] or "未找到"))
    devs = hc.get("devices") or []
    if devs:
        print("     计算设备      :")
        for i, dev in enumerate(devs, 1):
            print("       #%d %-4s %s" % (i, dev.get("type", "?"), dev.get("name")))
    else:
        print("     计算设备      : 未检测到（hashcat 需要可用的 OpenCL/CUDA 后端）")
    if env.get("gpu", {}).get("name"):
        print("     GPU           : %s" % env["gpu"]["name"])
    print("\n提示：缺少组件时，Windows 上可直接下载 hashcat 官方压缩包解压；"
          "rar2john 来自 John the Ripper jumbo 的 run 目录。")
    return 0


def main():
    _force_utf8_pipes()
    parser = argparse.ArgumentParser(description="RAR5 本地密码恢复控制台")
    parser.add_argument("--host", default="127.0.0.1", help="监听地址（默认仅本机）")
    parser.add_argument("--port", type=int, default=8765, help="监听端口")
    parser.add_argument("--no-browser", action="store_true", help="不要自动打开浏览器")
    parser.add_argument("--demo", action="store_true", help="演示模式：不调用 hashcat")
    parser.add_argument("--check", action="store_true", help="只做环境自检")
    args = parser.parse_args()

    if args.check:
        return cmd_check()

    port = find_port(args.host, args.port)
    httpd = serve(args.host, port, demo=args.demo)
    url = "http://%s:%d/" % (args.host, port)

    print(BANNER)
    print("  界面地址: %s" % url)
    print("  仅监听本机回环地址，不对外暴露。按 Ctrl+C 退出。\n")
    if args.demo:
        print("  ⚠ 演示模式：不会真正调用 hashcat。\n")

    # 后台探测环境，页面会轮询拿到结果
    threading.Thread(target=ENVIRONMENT.probe, daemon=True).start()

    if not args.no_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()

    try:
        httpd.serve_forever(poll_interval=0.3)
    except KeyboardInterrupt:
        print("\n已退出。")
    finally:
        httpd.server_close()
        time.sleep(0.1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
