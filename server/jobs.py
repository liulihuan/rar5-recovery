"""破解任务：启动 hashcat 子进程、流式解析输出、维护可轮询的状态快照。"""
from __future__ import annotations

import os
import subprocess
import threading
import time
import uuid

from . import hashcat as hc
from .env import IS_WIN, run_capture
from .rar import write_hash_file

APP_DIR = os.path.join(os.path.expanduser("~"), ".rar5rec")
JOBS_DIR = os.path.join(APP_DIR, "jobs")
MAX_LOG = 1500


def ensure_dirs():
    os.makedirs(JOBS_DIR, exist_ok=True)


def fmt_duration(sec):
    sec = max(0, int(sec))
    if sec < 60:
        return "%d 秒" % sec
    if sec < 3600:
        return "%d 分 %02d 秒" % (sec // 60, sec % 60)
    if sec < 86400:
        return "%d 小时 %02d 分" % (sec // 3600, (sec % 3600) // 60)
    return "%d 天 %d 小时" % (sec // 86400, (sec % 86400) // 3600)


class JobError(Exception):
    pass


class Job:
    def __init__(self, cfg, hash_text):
        ensure_dirs()
        self.id = uuid.uuid4().hex[:8]
        self.cfg = dict(cfg)
        self.cfg.setdefault("hashcat_path", "hashcat")
        self.workdir = os.path.join(JOBS_DIR, time.strftime("%Y%m%d-%H%M%S-") + self.id)
        os.makedirs(self.workdir, exist_ok=True)
        self.hash_file = os.path.join(self.workdir, "hash.txt")
        self.potfile = os.path.join(self.workdir, "hashcat.potfile")
        self.hash_value = write_hash_file(hash_text, self.hash_file)

        self.cfg["session"] = "rar5rec_" + self.id
        self.command = hc.build_command(self.cfg, self.hash_file, self.potfile)

        self.lock = threading.RLock()
        self.logs = []
        self.seq = 0
        self.status = "preparing"
        self.speed = 0
        self.device = None
        self.progress_cur = 0
        self.progress_total = 0
        self.recovered = 0
        self.recovered_total = 1
        self.eta = ""
        self.password = None
        self.error = None
        self.started_at = time.time()
        self.finished_at = None
        self.proc = None
        self._stop_flag = False

        self._log("任务已创建，hash 已写入 %s" % os.path.basename(self.hash_file), "info")
        self._log("$ " + " ".join(self.command), "cmd")

    # ---------- 日志 ----------
    def _log(self, text, level="info"):
        with self.lock:
            self.seq += 1
            self.logs.append({"seq": self.seq, "lvl": level, "text": text, "t": time.time()})
            if len(self.logs) > MAX_LOG:
                del self.logs[: len(self.logs) - MAX_LOG]

    # ---------- 状态 ----------
    def snapshot(self, since=0):
        with self.lock:
            elapsed = int((self.finished_at or time.time()) - self.started_at)
            pct = 0.0
            if self.progress_total:
                pct = min(100.0, self.progress_cur * 100.0 / self.progress_total)
            elif self.status == "cracked":
                pct = 100.0
            return {
                "id": self.id,
                "status": self.status,
                "speed": self.speed,
                "device": self.device,
                "progress": {
                    "cur": self.progress_cur,
                    "total": self.progress_total,
                    "pct": round(pct, 2),
                },
                "recovered": self.recovered,
                "recovered_total": self.recovered_total,
                "eta": self.eta,
                "elapsed": elapsed,
                "password": self.password,
                "error": self.error,
                "mode": self.cfg.get("mode"),
                "attack": self.cfg.get("attack"),
                "mask": self.cfg.get("mask"),
                "workdir": self.workdir,
                "command": " ".join(self.command),
                "logs": [x for x in self.logs if x["seq"] > since][-400:],
                "last_seq": self.seq,
            }

    # ---------- 生命周期 ----------
    def start(self):
        threading.Thread(target=self._run, name="job-" + self.id, daemon=True).start()

    def _run(self):
        try:
            self.status = "running"
            self._log("已启动 hashcat（模式 %s）" % self.cfg.get("mode"), "info")
            self.proc = subprocess.Popen(
                self.command,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                bufsize=0,
                creationflags=0x08000000 if IS_WIN else 0,
            )
            self._pump(self.proc)
            code = self.proc.wait()
            self._finish(code)
        except FileNotFoundError:
            self._fail("找不到 hashcat 可执行文件，请在环境设置里指定 hashcat.exe 的完整路径。")
        except Exception as exc:  # noqa: BLE001
            self._fail("运行异常：%s" % exc)

    def _pump(self, proc):
        """按块读取输出：hashcat 用 \\r 刷新状态，按行读会卡住。"""
        fd = proc.stdout.fileno()
        buf = b""
        while True:
            if self._stop_flag:
                break
            try:
                chunk = os.read(fd, 8192)
            except OSError:
                break
            if not chunk:
                break
            buf += chunk
            while True:
                idx_r = buf.find(b"\r")
                idx_n = buf.find(b"\n")
                idxs = [i for i in (idx_r, idx_n) if i >= 0]
                if not idxs:
                    break
                idx = min(idxs)
                raw, buf = buf[:idx], buf[idx + 1 :]
                line = raw.decode("utf-8", "replace")
                self._handle_line(line)
        if buf:
            self._handle_line(buf.decode("utf-8", "replace"))

    def _handle_line(self, raw_line):
        line = hc.strip_ansi(raw_line).strip()
        if not line:
            return

        if line.startswith("{"):
            info = hc.parse_status_json(line)
            if info:
                self._apply(info)
                return

        info = hc.parse_status_text(line)
        if info and ("Status" in line or "Speed" in line or "Progress" in line or "Recovered" in line):
            self._apply(info)
            if info.get("status") == "cracked":
                self._log("hashcat 报告已找到密码。", "ok")
            return

        if line.startswith("Hash.Target") or line.startswith("Hash.Mode"):
            return
        if line.startswith("Session..........") or line.startswith("Status..........."):
            return
        self._log(line, "raw")

    def _apply(self, info):
        with self.lock:
            if "speed" in info:
                self.speed = info["speed"]
            if "device_name" in info:
                self.device = info["device_name"]
            if "progress_cur" in info:
                self.progress_cur = info["progress_cur"]
            if "progress_total" in info:
                self.progress_total = info["progress_total"]
            if "recovered" in info:
                self.recovered = info["recovered"]
            if "recovered_total" in info:
                self.recovered_total = info["recovered_total"]
            if info.get("eta"):
                self.eta = info["eta"]
            st = (info.get("status") or "").lower()
            if st in ("cracked", "exhausted"):
                pass

    def _read_password(self):
        cmd = hc.show_command(self.cfg, self.hash_file, self.potfile)
        code, out = run_capture(cmd, timeout=120)
        return hc.parse_show_output(out)

    def _finish(self, code):
        self.finished_at = time.time()
        if self._stop_flag:
            self.status = "stopped"
            self._log("任务已被手动停止。", "warn")
            return
        pwd = self._read_password()
        if pwd is not None:
            self.password = pwd
            self.status = "cracked"
            self.recovered = max(self.recovered, 1)
            self.progress_cur = self.progress_total or self.progress_cur
            self._log("🎉 密码已恢复：%s" % pwd, "ok")
            return

        self.status = "exhausted"
        self.eta = ""
        hint = {
            0: "已正常结束，但搜索空间内没有命中。",
            1: "hashcat 参数或输入错误。",
            2: "运行时错误（常见于驱动/OpenCL 问题）。",
            3: "会话被中止。",
        }.get(code, "hashcat 退出码 %s。" % code)
        self._log("未找到密码。" + hint, "warn")
        self._log("可以扩大字符集/长度区间、换更全的字典，或加规则文件。", "info")

    def _fail(self, msg):
        self.error = msg
        self.status = "error"
        self.finished_at = time.time()
        self._log(msg, "err")

    def stop(self):
        self._stop_flag = True
        proc = self.proc
        if proc and proc.poll() is None:
            try:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
            except Exception:  # noqa: BLE001
                pass
        return True


class DemoJob(Job):
    """没有 hashcat 时的界面演示任务（不做任何真实计算）。"""

    def start(self):
        threading.Thread(target=self._demo, name="demo-" + self.id, daemon=True).start()

    def _demo(self):
        self.status = "running"
        keyspace = 26 ** 8
        self.progress_total = keyspace
        self.recovered_total = 1
        self.device = "DEMO GPU · 演示数据"
        step = keyspace // 40
        for i in range(1, 41):
            if self._stop_flag:
                self.status = "stopped"
                self._log("任务已被手动停止。", "warn")
                return
            time.sleep(0.25)
            with self.lock:
                self.speed = 13800 + i * 21
                self.progress_cur = step * i
                left = (keyspace - self.progress_cur) / max(1, self.speed)
                self.eta = fmt_duration(left)
                if i % 8 == 0:
                    self._log("Progress %d/%d" % (self.progress_cur, keyspace), "raw")
        self.password = "demo-P@ssw0rd"
        self.status = "cracked"
        self.recovered = 1
        self.progress_cur = keyspace
        self.finished_at = time.time()
        self._log("🎉 密码已恢复：%s" % self.password, "ok")


class JobManager:
    def __init__(self):
        self.lock = threading.Lock()
        self.current = None
        self.demo = False

    def start(self, cfg, hash_text):
        with self.lock:
            if self.current and self.current.status in ("preparing", "running"):
                raise JobError("已有任务在运行，请先停止。")
            cls = DemoJob if self.demo else Job
            if not self.demo:
                if not cfg.get("hashcat_path"):
                    raise JobError("未检测到 hashcat，请先配置路径。")
                if not os.path.isfile(cfg["hashcat_path"]):
                    raise JobError("hashcat 路径无效：%s" % cfg["hashcat_path"])
                if cfg.get("attack") in ("dict", "hybrid"):
                    wl = cfg.get("wordlist") or ""
                    if not os.path.isfile(wl):
                        raise JobError("字典文件不存在：%s" % wl)
                if cfg.get("rules") and not os.path.isfile(cfg["rules"]):
                    raise JobError("规则文件不存在：%s" % cfg["rules"])
            job = cls(cfg, hash_text)
            self.current = job
        job.start()
        return job

    def stop(self):
        with self.lock:
            job = self.current
        if job:
            return job.stop()
        return False

    def snapshot(self, since=0):
        with self.lock:
            job = self.current
        if not job:
            return {"status": "idle", "logs": [], "last_seq": 0}
        return job.snapshot(since)

    def clear(self):
        with self.lock:
            if self.current and self.current.status in ("preparing", "running"):
                raise JobError("任务运行中，无法清除。")
            self.current = None


MANAGER = JobManager()
