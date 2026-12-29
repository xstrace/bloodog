# BloodDog IR — 离线应急响应、AD 安全与二进制/脚本静态分析工作台

> **在线直接访问（GitHub Pages，纯浏览器本地运算，数据绝不上传）：**  
> **https://xstrace.github.io/bloodog/**

BloodDog IR 是一款**零后端、零数据库、零外部依赖、严格离线（CSP `connect-src 'none'`）**的应急响应与安全分析工具集，遵循 **Apple Human Interface Guidelines**（默认明亮浅色模式，支持一键切换 macOS 深色模式）：

1. **单文件、零门槛只读采集器库 (`collectors/`)**：每个目标平台只需拷贝**单个文件**发给现场运维运行，无需配置复杂环境：
   - `collectors/triage_linux.sh` — Linux 零依赖纯 Bash 采集器 → 输出 `triage_<host>_<ts>.zip`
   - `collectors/triage_windows.ps1` — Windows 原生 PowerShell 采集器 → 输出 `triage_<host>_<ts>.zip`
   - `collectors/triage_macos.sh` — macOS 零依赖纯 Bash 采集器 → 输出 `triage_<host>_<ts>.zip`
   - `collectors/ad_collect.py` — 跨平台单文件 Python AD 域只读采集器（无参数直接启动交互向导，严格 `read_only=True` + 分页限流）
2. **单文件浏览器分析工作台 (`bloodog.html`)**：在 Mac / Windows / Linux 上**直接双击打开**（支持 `file://` 与 GitHub Pages，无需 Node.js），支持同时拖入多种证据包或任意待分析文件自动分流解析。

---

## 一、快速上手

### 1. 打开分析台（在线或离线双击）
- **在线免下载**：直接打开 **[https://xstrace.github.io/bloodog/](https://xstrace.github.io/bloodog/)**（静态页面加载完成后即可断网使用，页面通过严格 `Content-Security-Policy` 禁止一切网络外发请求）。
- **本地离线双击**：直接双击仓库根目录编译好的 **[`bloodog.html`](./bloodog.html)**（兼容 Safari / Chrome / Edge / Firefox）：
  - 拖入 `.zip`（主机取证包，支持多机同时导入）、`.json.gz`（AD 域快照）或任意 `.exe/.dll/.elf/.macho/.ps1/.sh/.pdf` 文件，系统自动识别并路由分析；
  - 或点击 **「全场景联合演练 (AD 域 + 3 台主机)」** / **「文件与载荷万能分析」** 一键体验。

> 注意：不要直接双击 `web/index.html`（那是 Vite 开发源码模板）。修改前端源码后重新构建：
> ```bash
> cd web && npm install && npm run build && cp dist/index.html ../bloodog.html
> ```

### 2. 单文件采集脚本用法（发给运维直接跑）

```bash
# Linux 应急取证（零依赖，无需 Python/jq，自动打包 .zip）
sudo bash collectors/triage_linux.sh

# macOS 应急取证（零依赖，自动打包 .zip）
sudo bash collectors/triage_macos.sh

# Windows 应急取证（原生 PowerShell 5.1/7，含最近 7 天高危安全/PowerShell 事件）
powershell -ExecutionPolicy Bypass -File collectors\triage_windows.ps1

# AD 域只读采集（单文件，需 pip install ldap3；无参数运行直接进入交互向导）
python3 collectors/ad_collect.py
```

---

## 二、核心分析模块

1. **AD 域身份安全分析**
   - 态势总览、**Apple Freeform 风格全局纵览（分区容器卡片 + 智能收敛 `+N` 气泡 + 左侧同步大纲）**、关系图谱（智能二维分块排版 + ACL 降噪筛选 + A→B 路径追踪）、18 项安全规则审计、资产明细；
   - **AD 双快照基线对比 (Snapshot Diff)**：对比历史基线与当前快照，高亮新增高危 ACL、委派/预认证退化与特权组成员变动。
2. **主机与多机应急取证 (Host & Fleet Triage)**
   - **风险研判总览**：内置 17 项跨平台应急规则（Web 拉起 Shell、内存驻留已删进程、混淆 PowerShell、C2 外联、横向移动、`/etc/ld.so.preload`、WMI 订阅、UID=0 影子后门、SSH/RDP 爆破、清除审计日志 `1102` 等）；
   - **交互式进程树**、**主机 ↔ 进程 ↔ 远端 IP 通信拓扑图**、**持久化与账号体检**、**统一攻击时间线**；
   - **多机稀有度对比 (Fleet Stacking)**：一次拖入多台主机 `.zip`，自动折叠共性正常基线，置顶标红单机独有的异常进程、持久化、外联与账号。
3. **文件与载荷万能静态分析 (Universal Artifact & Payload Analyzer)**
   - **全平台二进制深度解析**：
     - **Windows PE / PE+ (`.exe`/`.dll`/`.sys`)**：头信息、ASLR/DEP/CFG 缓解特性、节区 RWX 与分块熵值热图、导入表与高危 API 分类（注入/凭证窃取/持久化/反调试）、导出表、PDB 调试路径溯源、Authenticode PKCS#7 DER 证书主体提取、Overlay 尾部附加数据检测、扩展名伪装告警；
     - **Linux ELF (32/64-bit)**：头部架构、`PT_INTERP`/NX/PIE/RELRO、节区熵值、静态链接与 Stripped 判定、动态依赖库与敏感符号、Build-ID；
     - **macOS Mach-O & Universal Fat**：多架构识别、段/节区、动态库/Framework 劫持检查、**`LC_CODE_SIGNATURE` 解析（CodeDirectory Identifier / TeamID / Ad-Hoc 标识 / 内嵌 Entitlements XML 权限审计 / CMS 证书链）**；
     - **归档与文档审计**：ZIP / Office OpenXML / JAR / APK 内部文件列表（VBA 宏 `vbaProject.bin`、双重扩展名、路径穿越）与 PDF 主动脚本标签 (`/JavaScript`, `/OpenAction`, `/Launch`)；
   - **脚本与长文本多层解混淆 & XOR 破译**：支持直接粘贴长命令或上传脚本，自动递归展开 PowerShell 反引号 / `-f` 格式化 / 字符串拼接 / `-EncodedCommand` UTF-16LE / `GzipStream` / `DeflateStream`、Bash `$'\x..'` / `${IFS}` / `base64 -d`、`String.fromCharCode` / Hex / URL，并内置 **0x01–0xFF 单字节 XOR 离线爆破**、ASCII/UTF-16LE 字符串分类提取与分页 Hex 检视器。
4. **跨模块案情故事板 & 离线应急随身工具箱**
   - 任意模块线索一键钉入案情线，标注 MITRE 战术阶段与批注，导出交付级 **HTML / Markdown 复盘报告**；
   - 随身离线载荷解码、跨全部已导入证据的 IOC 全局反查、高频 Windows Event ID / 域渗透重点端口速查。

---

## 三、零外联隐私保障与自动化测试

- **严格零外联 (`file://` 与 GitHub Pages 均生效)**：
  - 生产单文件内置严格 `Content-Security-Policy`（`default-src 'none'; connect-src 'none'; frame-src 'none'; object-src 'none'`），在浏览器引擎层彻底禁止任何 `fetch` / `XHR` / `WebSocket` / `sendBeacon` 与外部字体/脚本加载；
  - MD5 / SHA-1 / SHA-256 全部采用纯 TypeScript 实现，不依赖安全上下文限定 API，在本地 `file://` 断网环境同样可靠。
- **运行完整自动化测试套件**：

```bash
# 前端引擎、二进制解析、多层解混淆与零外联 CSP 安全回归测试 (Vitest, 31 项)
cd web && npm test

# Python AD 采集器与跨平台单文件应急脚本实测 (unittest, 12 项)
python3 -m unittest discover -s collector/tests -v
```
