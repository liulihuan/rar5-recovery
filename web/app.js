/* RAR5 密码恢复台 —— 前端逻辑（原生 JS，无依赖） */
(() => {
  "use strict";

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  const state = {
    env: null,
    demo: false,
    hash: "",
    mode: 13000,
    attack: "mask",
    job: null,
    seq: 0,
    polling: false,
    lastSpeed: Number(localStorage.getItem("rar5rec.speed") || 0),
  };

  /* ---------------- 工具函数 ---------------- */
  const fmtInt = (n) => (n || 0).toLocaleString("zh-CN");

  function fmtCount(n) {
    if (!n) return "0";
    if (n >= 1e12) return (n / 1e12).toFixed(2) + " 万亿";
    if (n >= 1e8) return (n / 1e8).toFixed(2) + " 亿";
    if (n >= 1e4) return (n / 1e4).toFixed(1) + " 万";
    return fmtInt(n);
  }

  function fmtSpeed(n) {
    if (!n) return "—";
    if (n >= 1e6) return (n / 1e6).toFixed(2) + "M";
    if (n >= 1e3) return (n / 1e3).toFixed(1) + "k";
    return String(Math.round(n));
  }

  function fmtDuration(sec) {
    if (!isFinite(sec) || sec < 0) return "—";
    if (sec < 60) return Math.round(sec) + " 秒";
    if (sec < 3600) return Math.floor(sec / 60) + " 分 " + Math.round(sec % 60) + " 秒";
    if (sec < 86400) return Math.floor(sec / 3600) + " 小时 " + Math.round((sec % 3600) / 60) + " 分";
    const d = Math.floor(sec / 86400);
    const h = Math.round((sec % 86400) / 3600);
    return d + " 天 " + h + " 小时";
  }

  let toastTimer = null;
  function toast(msg) {
    const el = $("#toast");
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove("show"), 2200);
  }

  async function api(path, body) {
    const opt = body === undefined ? {} : {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    };
    const res = await fetch(path, opt);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || ("请求失败 " + res.status));
    return data;
  }

  /* ---------------- 环境状态 ---------------- */
  function renderEnv(env, demo) {
    const box = $("#envPills");
    box.innerHTML = "";
    if (!env || !env.ready) {
      box.innerHTML = '<span class="pill pill-idle">正在探测环境…</span>';
      return;
    }
    const add = (cls, text, title) => {
      const el = document.createElement("span");
      el.className = "pill " + cls;
      el.textContent = text;
      if (title) el.title = title;
      box.appendChild(el);
    };

    if (demo) add("pill-warn", "演示模式", "不会真正调用 hashcat");

    const hc = env.hashcat || {};
    if (hc.ok) add("pill-ok", "hashcat " + (hc.version || "已就绪"), hc.path);
    else add("pill-bad", "未找到 hashcat", "点击右侧「刷新」，或在高级选项里手动指定 hashcat.exe");

    const devs = hc.devices || [];
    const gpu = devs.find((d) => (d.type || "").includes("GPU")) || devs[0];
    if (gpu) add("pill-ok", gpu.name, "GPU 后端：" + gpu.type);
    else if (env.gpu && env.gpu.name) add("pill-ok", env.gpu.name, "来自 nvidia-smi");
    else add("pill-warn", "未检测到 GPU", "hashcat 需要可用的 OpenCL/CUDA 后端");

    const r2j = env.rar2john || {};
    if (r2j.ok) add("pill-ok", "rar2john 就绪", r2j.path);
    else add("pill-bad", "缺少 rar2john", "需安装 John the Ripper jumbo，或用「手动粘贴哈希」");

    if (hc.path) $("#hashcatPath").value = $("#hashcatPath").value || hc.path;
    if (r2j.path) $("#rar2johnPath").value = $("#rar2johnPath").value || r2j.path;
  }

  async function loadEnv(refresh) {
    try {
      const data = refresh
        ? await api("/api/env/refresh", {
            hashcat_path: $("#hashcatPath").value.trim() || null,
            rar2john_path: $("#rar2johnPath").value.trim() || null,
          })
        : await api("/api/env");
      state.env = data.env;
      state.demo = data.demo;
      renderEnv(data.env, data.demo);
      if (data.env && data.env.ready === false) setTimeout(() => loadEnv(false), 1200);
    } catch (err) {
      $("#envPills").innerHTML = '<span class="pill pill-bad">环境探测失败</span>';
    }
  }

  /* ---------------- 掩码与搜索空间 ---------------- */
  const CHARSET_SIZE = { "?l": 26, "?u": 26, "?d": 10, "?s": 33 };

  function selectedCharsets() {
    return $$("#charsetChips input:checked").map((i) => i.value);
  }

  function lengthRange() {
    const lo = Math.max(1, Math.min(32, parseInt($("#lenMin").value, 10) || 1));
    let hi = Math.max(1, Math.min(32, parseInt($("#lenMax").value, 10) || lo));
    if (hi < lo) hi = lo;
    return [lo, hi];
  }

  function currentMask() {
    if ($("#useCustomMask").checked) {
      return { mask: $("#customMask").value.trim() || "?a?a?a?a", charset: "" };
    }
    const cs = selectedCharsets();
    const [lo] = lengthRange();
    return { mask: "?1".repeat(lo), charset: cs.join("") };
  }

  function keyspace() {
    if ($("#useCustomMask").checked) {
      const m = $("#customMask").value.trim();
      if (!m) return 0;
      let total = 1;
      for (const token of m.match(/\?[a-zA-Z1-4]|./g) || []) {
        if (token === "?a") total *= 95;
        else if (token === "?b") total *= 256;
        else if (CHARSET_SIZE[token]) total *= CHARSET_SIZE[token];
        else if (/^\?[1-4]$/.test(token)) total *= 33;
        else total *= 1;
      }
      return total;
    }
    const cs = selectedCharsets();
    if (!cs.length) return 0;
    const pool = cs.reduce((sum, c) => sum + (CHARSET_SIZE[c] || 0), 0);
    const [lo, hi] = lengthRange();
    let total = 0;
    for (let n = lo; n <= hi; n++) total += Math.pow(pool, n);
    return total;
  }

  function refreshMaskPreview() {
    const cs = selectedCharsets();
    const [lo, hi] = lengthRange();
    const custom = $("#useCustomMask").checked;
    $("#customMask").classList.toggle("hidden", !custom);
    $("#charsetChips").closest(".field").classList.toggle("hidden", custom);
    $("#lenMin").closest(".field").classList.toggle("hidden", custom);

    if (custom) {
      $("#maskPreview").textContent = $("#customMask").value.trim() || "?a?a?a?a";
    } else {
      const body = cs.length ? "[" + cs.map((c) => c.replace("?", "")).join("") + "]" : "[空]";
      $("#maskPreview").textContent =
        lo === hi ? body.repeat(lo) : body.repeat(lo) + " … " + body.repeat(hi);
    }

    const space = keyspace();
    $("#keyspace").textContent = space ? fmtCount(space) : "—";
    $("#keyspace").title = space ? fmtInt(space) : "";

    const speed = state.lastSpeed || (state.demo ? 14000 : 20000);
    if (space && speed) {
      $("#timeEstimate").textContent = fmtDuration(space / speed);
      $("#timeEstimate").title = "按 " + fmtInt(Math.round(speed)) + " H/s 估算";
    } else {
      $("#timeEstimate").textContent = "—";
    }
  }

  /* ---------------- 哈希 ---------------- */
  function setHash(h, mode, meta) {
    state.hash = h || "";
    state.mode = mode || state.mode;
    $("#hashInput").value = state.hash;
    const badge = $("#modeBadge");
    badge.textContent = {
      13000: "RAR5",
      12500: "RAR3-hp",
      23700: "RAR3-p",
    }[state.mode] || String(state.mode);
    badge.classList.remove("hidden");

    const prev = $("#hashPreview");
    prev.classList.remove("hidden");
    $("#hashPreviewText").textContent =
      (meta && meta.header_encrypted ? "头部加密 · " : "") + state.hash.slice(0, 40) + "…";
  }

  async function extractHash() {
    const path = $("#rarPath").value.trim();
    if (!path) { toast("先选择压缩包"); return; }
    const btn = $("#btnExtract");
    btn.disabled = true;
    btn.textContent = "提取中…";
    try {
      const data = await api("/api/hash/extract", {
        rar_path: path,
        rar2john_path: $("#rar2johnPath").value.trim() || null,
      });
      setHash(data.hash, data.mode, data.meta);
      toast("哈希提取成功，模式 " + data.mode);
    } catch (err) {
      toast(err.message);
    } finally {
      btn.disabled = false;
      btn.textContent = "提取哈希";
    }
  }

  /* ---------------- 任务 ---------------- */
  function collectConfig() {
    const [lo, hi] = lengthRange();
    const m = currentMask();
    const cfg = {
      hashcat_path: $("#hashcatPath").value.trim(),
      attack: state.attack,
      mode: state.mode,
      workload: parseInt($("#workload").value, 10) || 2,
      optimized: $("#optimized").checked,
      force: $("#force").checked,
    };
    if (state.attack === "mask") {
      cfg.mask = m.mask;
      cfg.custom_charset = m.charset;
      cfg.increment = !$("#useCustomMask").checked && hi > lo;
      cfg.length_min = lo;
      cfg.length_max = hi;
    } else if (state.attack === "dict") {
      cfg.wordlist = $("#wordlist").value.trim();
      cfg.rules = $("#rules").value.trim();
    } else {
      cfg.wordlist = $("#wordlist2").value.trim();
      cfg.hybrid_mask = $("#hybridMask").value.trim() || "?d?d?d?d";
      cfg.rules = $("#rules").value.trim();
    }
    return cfg;
  }

  async function startJob() {
    if (!state.hash.trim()) { toast("请先选择压缩包并提取哈希"); return; }
    const cfg = collectConfig();
    if (state.attack !== "mask" && !cfg.wordlist) { toast("请选择字典文件"); return; }

    setRunning(true);
    $("#resultCard").classList.add("hidden");
    $("#log").innerHTML = "";
    state.seq = 0;

    try {
      const data = await api("/api/job/start", { config: cfg, hash: state.hash });
      state.job = data.job;
      appendLogs(data.job.logs || [], true);
      state.seq = data.job.last_seq || 0;
      renderJob(data.job);
      pollLoop();
    } catch (err) {
      setRunning(false);
      toast(err.message);
    }
  }

  async function stopJob() {
    try {
      await api("/api/job/stop", {});
      toast("正在停止…");
    } catch (err) {
      toast(err.message);
    }
  }

  function setRunning(running) {
    $("#btnStart").classList.toggle("hidden", running);
    $("#btnStop").classList.toggle("hidden", !running);
    $("#btnExtract").disabled = running;
    state.polling = running;
  }

  async function pollLoop() {
    while (state.polling) {
      try {
        const data = await api("/api/job?since=" + state.seq);
        const job = data.job;
        state.job = job;
        appendLogs(job.logs || []);
        state.seq = job.last_seq || state.seq;
        renderJob(job);
        if (!["running", "preparing"].includes(job.status)) {
          setRunning(false);
          if (job.speed) {
            state.lastSpeed = job.speed;
            localStorage.setItem("rar5rec.speed", String(job.speed));
          }
          break;
        }
      } catch (err) {
        console.warn(err);
      }
      await new Promise((r) => setTimeout(r, 800));
    }
  }

  const STATUS_TEXT = {
    idle: "待启动",
    preparing: "准备中",
    running: "正在穷举",
    cracked: "已找到密码",
    exhausted: "搜索空间已穷尽",
    stopped: "已停止",
    error: "出错",
  };

  function renderJob(job) {
    if (!job) return;
    const st = job.status || "idle";
    $("#statusText").textContent = STATUS_TEXT[st] || st;
    $("#statusDot").className = "dot " + st;
    $("#deviceText").textContent = job.device ? "· " + job.device : "";

    const speed = job.speed || 0;
    $("#mSpeed").textContent = speed ? fmtSpeed(speed) : "—";
    $("#mTried").textContent = job.progress && job.progress.cur ? fmtCount(job.progress.cur) : "—";
    $("#mTotal").textContent =
      job.progress && job.progress.total ? "共 " + fmtCount(job.progress.total) : "";
    $("#mEta").textContent =
      job.eta || (speed && job.progress && job.progress.total
        ? fmtDuration((job.progress.total - job.progress.cur) / speed)
        : "—");
    $("#mElapsed").textContent = job.elapsed ? "已运行 " + fmtDuration(job.elapsed) : "";

    const pct = job.progress ? job.progress.pct || 0 : 0;
    $("#barFill").style.width = Math.min(100, pct) + "%";
    $("#barFill").classList.toggle("done", st === "cracked");
    $("#barPct").textContent = pct.toFixed(pct >= 10 ? 1 : 2) + "%";
    $("#barNote").textContent =
      st === "cracked" ? "命中" : st === "running" ? "运行中" : "";

    if (st === "cracked" && job.password !== null && job.password !== undefined) {
      showResult(job);
    }
    if (st === "error" && job.error) toast(job.error);
  }

  function showResult(job) {
    $("#resultCard").classList.remove("hidden");
    $("#pwdText").textContent = job.password;
    $("#resultTime").textContent =
      "耗时 " + fmtDuration(job.elapsed) + (job.device ? " · " + job.device : "");
  }

  /* ---------------- 日志 ---------------- */
  function appendLogs(lines, reset) {
    const box = $("#log");
    if (reset) box.innerHTML = "";
    const empty = $(".log-empty", box);
    if (empty) empty.remove();
    for (const item of lines) {
      const span = document.createElement("span");
      span.className = "log-line " + (item.lvl || "raw");
      span.textContent = item.text;
      box.appendChild(span);
    }
    if (!box.children.length) {
      box.innerHTML = '<span class="log-empty">等待任务启动…</span>';
      return;
    }
    if ($("#autoScroll").checked) box.scrollTop = box.scrollHeight;
  }

  /* ---------------- 事件绑定 ---------------- */
  function bind() {
    $$("[data-browse]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const kind = btn.dataset.browse;
        const target = btn.dataset.target;
        btn.disabled = true;
        try {
          const data = await api("/api/dialog", { kind });
          if (data.path) {
            if (target) $("#" + target).value = data.path;
            else if (kind === "rar") $("#rarPath").value = data.path;
            else if (kind === "wordlist") $("#wordlist").value = data.path;
            else if (kind === "rules") $("#rules").value = data.path;
            else if (kind === "hashcat") $("#hashcatPath").value = data.path;
            else if (kind === "rar2john") $("#rar2johnPath").value = data.path;
            if (kind === "hashcat" || kind === "rar2john") loadEnv(true);
          } else if (data.error) {
            toast(data.error);
          }
        } catch (err) {
          toast(err.message);
        } finally {
          btn.disabled = false;
        }
      });
    });

    $("#btnExtract").addEventListener("click", extractHash);
    $("#btnRefreshEnv").addEventListener("click", () => { loadEnv(true); toast("已重新探测"); });

    $("#btnToggleHash").addEventListener("click", () => {
      $("#hashBox").classList.toggle("hidden");
    });

    $("#hashInput").addEventListener("input", (e) => {
      const v = e.target.value.trim();
      state.hash = v;
      if (v.startsWith("$rar5$")) state.mode = 13000;
      else if (v.startsWith("$RAR3$*0*")) state.mode = 12500;
      else if (v.startsWith("$RAR3$*1*")) state.mode = 23700;
      if (v) {
        $("#modeBadge").textContent = { 13000: "RAR5", 12500: "RAR3-hp", 23700: "RAR3-p" }[state.mode] || "";
        $("#modeBadge").classList.remove("hidden");
      }
    });

    $("#btnCopyHash").addEventListener("click", async () => {
      await navigator.clipboard.writeText(state.hash);
      toast("哈希已复制");
    });

    $$("#attackSeg .seg-item").forEach((item) => {
      item.addEventListener("click", () => {
        $$("#attackSeg .seg-item").forEach((x) => x.classList.remove("active"));
        item.classList.add("active");
        state.attack = item.dataset.attack;
        $$(".panel").forEach((p) => p.classList.toggle("hidden", p.dataset.panel !== state.attack));
      });
    });

    $$("#charsetChips input, #lenMin, #lenMax, #customMask, #useCustomMask").forEach((el) => {
      el.addEventListener("input", refreshMaskPreview);
      el.addEventListener("change", refreshMaskPreview);
    });
    // 兼容不支持 :has() 的浏览器
    const syncChips = () => {
      $$("#charsetChips .chip").forEach((chip) => {
        const box = $("input", chip);
        chip.classList.toggle("on", !!(box && box.checked));
      });
    };
    $$("#charsetChips input").forEach((el) => el.addEventListener("change", syncChips));
    syncChips();
    $("#useCustomMask").addEventListener("change", refreshMaskPreview);

    $("#workload").addEventListener("input", (e) => {
      const labels = { 1: "-w 1（低，省电）", 2: "-w 2（默认）", 3: "-w 3（高，发热）", 4: "-w 4（最高，可能不稳定）" };
      $("#wlLabel").textContent = labels[e.target.value] || "";
    });

    $("#btnStart").addEventListener("click", startJob);
    $("#btnStop").addEventListener("click", stopJob);

    $("#btnCopyPwd").addEventListener("click", async () => {
      const pwd = $("#pwdText").textContent;
      if (!pwd) return;
      await navigator.clipboard.writeText(pwd);
      toast("密码已复制到剪贴板");
    });

    $("#btnUnrar").addEventListener("click", async () => {
      const archive = $("#rarPath").value.trim();
      const password = $("#pwdText").textContent;
      if (!archive) { toast("压缩包路径为空"); return; }
      try {
        const dlg = await api("/api/dialog", { kind: "dir" });
        if (!dlg.path) return;
        toast("正在解压…");
        const res = await api("/api/unrar", { archive, password, out_dir: dlg.path });
        toast("解压完成：" + dlg.path);
        console.log(res.out);
      } catch (err) {
        toast(err.message);
      }
    });

    $("#btnClearLog").addEventListener("click", () => {
      $("#log").innerHTML = '<span class="log-empty">等待任务启动…</span>';
    });

    // 配置持久化
    let saveTimer = null;
    const persist = () => {
      clearTimeout(saveTimer);
      saveTimer = setTimeout(() => {
        api("/api/config", { config: collectConfig() }).catch(() => {});
      }, 900);
    };
    $$("input").forEach((el) => el.addEventListener("change", persist));
  }

  async function loadConfig() {
    try {
      const data = await api("/api/config");
      const cfg = data.config || {};
      if (cfg.wordlist) { $("#wordlist").value = cfg.wordlist; $("#wordlist2").value = cfg.wordlist; }
      if (cfg.rules) $("#rules").value = cfg.rules;
      if (cfg.attack) {
        const item = $(`#attackSeg .seg-item[data-attack="${cfg.attack}"]`);
        if (item) item.click();
      }
      if (cfg.workload) {
        $("#workload").value = cfg.workload;
        $("#workload").dispatchEvent(new Event("input"));
      }
    } catch (_) { /* 忽略 */ }
  }

  /* ---------------- 启动 ---------------- */
  document.addEventListener("DOMContentLoaded", () => {
    bind();
    refreshMaskPreview();
    loadConfig();
    loadEnv(false);
    $("#log").innerHTML = '<span class="log-empty">等待任务启动…</span>';
  });
})();
