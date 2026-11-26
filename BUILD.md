# 编译与依赖说明

本文说明如何从源码运行、如何打包成单文件可执行程序，以及运行它需要哪些外部软件。

---

## 一、运行它需要什么（终端用户视角）

**程序本身只是个外壳**（配置界面 + 调命令行），真正的计算全部交给 hashcat。所以哪怕拿到了编译好的 `RAR5Recovery.exe`，机器上仍然需要：

| 软件 | 用途 | 是否必需 | 获取方式 |
|---|---|---|---|
| **hashcat** | GPU 穷举内核，实际干活的就是它 | ✅ 必需 | <https://hashcat.net/hashcat/> 下载 7z 包解压即可，免安装 |
| **John the Ripper jumbo** 中的 `rar2john.exe` | 从 `.rar` 里提取可被 hashcat 使用的哈希 | ✅ 必需 | <https://www.openwall.com/john/> → `john-1.9.0-jumbo-1-win64.zip` 的 `run\rar2john.exe` |
| **WinRAR**（`UnRAR.exe`） | 破解成功后「一键解压」 | ⭕ 可选 | <https://www.win-rar.com/> |
| 显卡驱动（含 OpenCL 运行时） | 让 hashcat 能识别 GPU | ✅ 必需 | NVIDIA / AMD 官方最新驱动 |

放好之后在本程序里点「环境自检」或运行 `RAR5Recovery.exe --check`，三项都 `[ OK ]` 就能用。

> 目录不需要加 PATH，本程序会自动搜索 `C:\hashcat`、`C:\john\run` 等常见位置；搜不到时在界面「高级选项」里手动指定绝对路径即可。

---

## 二、从源码运行（开发者视角）

只需要 Python，**不需要装任何第三方包**：

```bash
git clone https://github.com/<your-name>/rar5-recovery.git
cd rar5-recovery
python app.py            # 自动打开 http://127.0.0.1:8765/
```

版本要求：Python **3.9+**（用到 `dict` 合并、`from __future__ import annotations` 等语法；3.13 实测通过）。

可选参数：

```bash
python app.py --check          # 只做环境自检
python app.py --demo           # 演示模式，不调用 hashcat
python app.py --port 9000      # 换端口
python app.py --no-browser     # 不自动开浏览器
```

跑单元测试：

```bash
python -m unittest discover -s tests -v
```

测试只覆盖命令构建与输出解析（不依赖 hashcat 与显卡），用于防止解析逻辑回归。

---

## 三、打包成单文件 exe（Windows）

### 方式 A：双击脚本

```bat
build.bat
```

产物：`dist\RAR5Recovery.exe`（约 8–12 MB，单文件，免安装）。

### 方式 B：手动敲命令

```bat
python -m pip install --upgrade pyinstaller

python -m PyInstaller ^
  --noconfirm --clean ^
  --onefile ^
  --name RAR5Recovery ^
  --add-data "web;web" ^
  --hidden-import server.http_api ^
  app.py
```

关键参数说明：

- `--add-data "web;web"` —— **必须**。前端三个文件在 `web/` 里，不打包进去运行时会 404。Windows 用分号分隔，Linux/macOS 要用冒号：`--add-data "web:web"`。
- `--hidden-import server.http_api` —— 入口是动态 import 的包内模块，不显式声明可能被裁剪。
- `--onefile` —— 单文件模式，运行时自解压到临时目录；代码里已用 `sys._MEIPASS` 兼容该路径。

### 方式 C：GitHub Actions 自动构建

仓库自带 `.github/workflows/build.yml`：

- 每次打 tag（`v1.0.0` 这种）或手动触发 `workflow_dispatch` 都会在 `windows-latest` 上跑测试并打包
- 产物在 Actions 运行页面的 **Artifacts** 里下载

```bash
git tag v1.0.0
git push origin v1.0.0
```

### 产物验证

```bat
dist\RAR5Recovery.exe --check
```

能打印出 hashcat / rar2john / GPU 三行状态即为正常。双击运行时它会启动本地服务并打开浏览器，关闭控制台窗口即退出。

---

## 四、常见打包问题

**杀毒软件报毒 / 直接删掉 exe**
hashcat 这类"密码恢复"工具及其外壳长期是杀软重点关照对象，PyInstaller 自解压行为又会加重误判。加白名单或改用「源码运行」方式最省事。仓库里没有任何联网、持久化或自启动代码，可自行审计。

**运行后页面 404**
多半是 `--add-data` 写错（Windows 用 `;`，类 Unix 用 `:`），或者打包时 `web/` 目录不在当前位置。

**exe 启动了但界面空白**
浏览器被拦了端口。看控制台打印的实际端口，手动访问 `http://127.0.0.1:<port>/`。

**体积偏大**
onefile 会把整个 Python 运行时塞进去，10 MB 上下属于正常。想更小可以加 `--exclude-module tkinter --exclude-module unittest`，收益有限。

**换机器就不行了**
exe 只是外壳，目标机仍需自行准备 hashcat 与 rar2john（见第一节）。这是设计取舍：hashcat 有几十 MB 的 OpenCL 内核与各厂商 runtime，不宜打进包里。

---

## 五、目录里哪些东西不该提交

`.gitignore` 已排除：`build/`、`dist/`、`*.spec`、`__pycache__/`、`*.potfile`。

**`*.potfile` 尤其注意**——它是 hashcat 的"已破解密码库"，明文存着恢复出来的密码，绝对不能进版本库。
