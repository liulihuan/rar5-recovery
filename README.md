# RAR5 Recovery Console

本地运行的 RAR 密码恢复控制台：**图形界面 + GPU 穷举**，底层调用 [hashcat](https://hashcat.net/hashcat/)，不联网、不上传任何数据。

> ⚠️ **使用范围**：仅可用于你本人拥有、或已获得所有者明确授权的压缩包。对他人文件进行密码破解在多数司法辖区属于违法行为，本项目不为此承担任何责任。

---

## 它能做什么

- 读取 `.rar` 并自动提取可破解的哈希（`rar2john`），识别 RAR5 / RAR3-hp / RAR3-p 并自动选择 hashcat 模式
- 三种穷举策略：**掩码穷举**、**字典攻击**、**字典＋后缀**（单词＋年份/数字这类真实密码模式）
- 实时显示速度、已尝试数量、进度与预计剩余时间
- 命中后直接给出明文密码，支持一键复制、一键用该密码解压
- 图形界面在浏览器中打开，服务只监听 `127.0.0.1`，关闭窗口即结束

## 必须先说清楚的技术事实

RAR 用的是标准 AES 加密，**没有后门、没有"解密算法"**。所谓的"解除密码"只有一种做法：按候选密码逐个试。因此：

- 纯数字 ≤ 6 位、常见单词：几分钟到几小时可以出
- 8 位以上随机混合（大小写+数字+符号）：单卡 GPU 基本不可能
- **RAR5 的密钥派生迭代次数很高，速度只有万级/秒**（比 ZIP 慢一到两个数量级），这也是本工具默认不建议盲目扩大长度的原因

工具本身不改变这个物理限制，它只是把"配置参数 → 跑 hashcat → 看结果"这套流程变得可视、可控。

---

## 环境准备

| 组件 | 作用 | 是否必需 |
|---|---|---|
| Python 3.9+ | 运行本工具 | 必需（**不需要任何第三方包**） |
| [hashcat](https://hashcat.net/hashcat/) | GPU 穷举内核 | 必需 |
| [John the Ripper jumbo](https://www.openwall.com/john/) 里的 `rar2john.exe` | 从 rar 中提取哈希 | 必需（也可手动粘贴哈希绕过） |
| WinRAR（`UnRAR.exe`） | 破解成功后一键解压 | 可选 |

Windows 上最省事的做法：

1. 下载 hashcat 官方 7z 包，解压到 `C:\hashcat`
2. 下载 John the Ripper jumbo（`john-1.9.0-jumbo-1-win64.zip`），解压后 `run\rar2john.exe` 就是需要的文件
3. 本工具会自动搜索上述常见路径；找不到时在界面「高级选项」里手动指定

自检：

```bash
python app.py --check
```

输出示例：

```
[ OK ] hashcat      : C:\hashcat\hashcat.exe  (v6.2.6)
[ OK ] rar2john     : C:\john\run\rar2john.exe
[ OK ] 解压工具      : C:\Program Files\WinRAR\UnRAR.exe
     计算设备      : #1 GPU  NVIDIA GeForce RTX 5070
```

---

## 快速开始

```bash
git clone https://github.com/your-name/rar5-recovery.git rar5-recovery
cd rar5-recovery
python app.py
```

浏览器会自动打开 `http://127.0.0.1:8765/`。

常用参数：

```bash
python app.py --port 9000     # 换端口
python app.py --no-browser    # 不自动开浏览器
python app.py --demo          # 演示模式：不调用 hashcat，只看界面
python app.py --check         # 只做环境自检
```

Windows 用户可直接双击 `run.bat`。

---

## 编译成可执行文件

不想装 Python 的话，可以打包成单文件 exe：

```bat
build.bat
```

或手动：

```bat
python -m pip install pyinstaller
python -m PyInstaller --noconfirm --clean --onefile --name RAR5Recovery ^
  --add-data "web;web" --hidden-import server.http_api app.py
```

产物为 `dist\RAR5Recovery.exe`（约 8 MB），双击即用。仓库还内置了 GitHub Actions：打一个 `v*` 标签就会在 Windows runner 上自动跑测试、打包并把 exe 传到 Artifacts。

**完整的依赖清单、打包参数逐项解释、常见报错排查见 [BUILD.md](BUILD.md)。**

> 注意：exe 只是外壳，**仍然需要本机已安装 hashcat 与 rar2john**。这一点无法通过打包解决，原因见 BUILD.md 第一节。


---

## 使用流程

1. **选择压缩包** → 点「提取哈希」。成功后会显示模式徽标（RAR5 / RAR3-hp / RAR3-p）。
   如果 `rar2john` 缺失，可以点「手动粘贴哈希」，把 `rar2john` 输出里 `$rar5$...` 那一段贴进来。
2. **选择策略**：
   - *掩码穷举*：勾选字符集 + 设定长度区间。界面会实时算出搜索空间，并按你上次实测的速度估算耗时。
   - *字典攻击*：选字典文件，强烈建议再挂一个 `rules\best64.rule`——它能把 `password` 扩展成 `Password1`、`p@ssword` 等常见变体，性价比远高于硬扩字符集。
   - *字典＋后缀*：`company` + `?d?d?d?d` → 覆盖 `company0000`~`company9999`。
3. **开始计算**。速度、进度、ETA 会每秒刷新；随时可以停止。
4. 命中后结果卡会高亮显示密码，可复制，也可直接选一个目录解压。

### 高级选项

- **GPU 负载 `-w`**：1 最省电，3 明显更快但发热大，4 可能触发驱动超时
- **`-O` 优化内核**：部分模式能显著提速，但会限制可处理的最大密码长度
- **`--force`**：老显卡/驱动不被 hashcat 认可时使用

---

## 项目结构

```
rar5-recovery/
├── app.py                 # 入口：参数解析、启动本地服务、打开浏览器
├── run.bat / run.sh       # 双击启动
├── build.bat              # 可选：用 PyInstaller 打成单文件 exe
├── BUILD.md               # 编译说明与依赖清单
├── server/
│   ├── env.py             # 探测 hashcat / rar2john / GPU 设备
│   ├── hashcat.py         # 命令行构建 + 状态输出解析（支持 --status-json）
│   ├── jobs.py            # 任务生命周期、流式读取、potfile 回读密码
│   ├── rar.py             # rar2john 提取哈希、命中后解压
│   └── http_api.py        # 本地 HTTP 服务与 JSON API
├── web/
│   ├── index.html
│   ├── app.css
│   └── app.js
├── tests/
│   └── test_parsing.py    # 命令构建与输出解析的单元测试
└── .github/workflows/
    └── build.yml          # 打 tag 自动构建 Windows exe
```

设计上有两点值得一提：

- **零依赖**：只用 Python 标准库（`http.server` + `subprocess`），不需要 Flask/Electron，也不需要 `tkinter`
- **按块读取进程输出**：hashcat 用 `\r` 原地刷新状态行，逐行 `readline()` 会一直卡住；这里用 `os.read()` 分块读再按 `\r`/`\n` 切分

## 本地 API

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/env` | 环境快照（组件路径、GPU 列表） |
| POST | `/api/env/refresh` | 指定路径重新探测 |
| POST | `/api/hash/extract` | 传入 `rar_path`，返回哈希与模式 |
| POST | `/api/job/start` | `{config, hash}` 启动任务 |
| GET | `/api/job?since=N` | 增量拉取状态与日志 |
| POST | `/api/job/stop` | 停止 |
| POST | `/api/unrar` | 用已知密码解压 |
| POST | `/api/dialog` | 弹出系统文件选择框（PowerShell） |

## 性能参考（RAR5，单卡 `-w 3`）

| 显卡 | 大致速度 | 8 位小写+数字（2.8 万亿）耗时 |
|---|---|---|
| RTX 3060 | ~1.2 万 H/s | 约 7.4 年 |
| RTX 4070 | ~2.5 万 H/s | 约 3.6 年 |
| RTX 4090 | ~4.5 万 H/s | 约 2 年 |

数字随驱动与具体哈希变化，仅用于建立"值不值得试"的直觉。

---

## 常见问题

**hashcat 报 `No devices found`**
显卡驱动没装 OpenCL 运行时。NVIDIA 装最新 Game Ready/Studio 驱动即可；AMD 需装 Adrenalin；或安装 `ocl-icd` + 对应厂商 runtime。

**速度只有几百 H/s**
多半是跑在 CPU 后端（POCL）上。用 `hashcat -I` 确认设备类型是 `GPU`。

**提示 `Token length exception`**
哈希被截断了。重新从 `rar2john` 输出里整段复制，注意不要漏掉结尾。

**中文路径报错**
hashcat 对非 ASCII 路径不友好。本工具已把 `hash.txt` 和 potfile 放进 `%USERPROFILE%\.rar5rec\jobs\` 下（纯 ASCII），压缩包本身也建议放在英文路径。

**进程停了还算不算？**
任务结束后 potfile 保留在工作目录，重跑同样参数会秒回结果。

---

## 许可证

MIT，见 [LICENSE](LICENSE)。软件按"现状"提供，不对使用后果作任何担保。
