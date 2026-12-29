# BloodDog IR — 轻量级离线应急响应与 AD 安全可视化工作台

BloodDog IR 是一款**零后端、零数据库、单文件离线即用**的应急响应与安全分析工具集：

1. **单文件、零门槛只读采集器库 (`collectors/`)**：每个目标平台只需拷贝**单个文件**发给现场运维运行，无需配置复杂环境：
   - `collectors/triage_linux.sh` — Linux 零依赖纯 Bash 采集器 → 输出 `triage_<host>_<ts>.zip`
   - `collectors/triage_windows.ps1` — Windows 原生 PowerShell 采集器 → 输出 `triage_<host>_<ts>.zip`
   - `collectors/triage_macos.sh` — macOS 零依赖纯 Bash 采集器 → 输出 `triage_<host>_<ts>.zip`
   - `collectors/ad_collect.py` — 跨平台单文件 Python AD 域只读采集器（无参数直接启动交互向导，严格 `read_only=True` + 分页限流）
2. **单文件浏览器分析工作台 (`bloodog.html`)**：在 Mac / Windows / Linux 上**直接双击打开**（支持 `file://`，无需 Node.js），支持同时拖入多种证据文件自动识别并展开分析。

---

## 一、快速上手

### 1. 打开分析台（零依赖）
直接双击仓库根目录编译好的 **[`bloodog.html`](./bloodog.html)**（兼容 Safari / Chrome / Edge / Firefox）：
- 拖入任意 `.zip`（主机取证包，支持一次多选多台主机）或 `.json.gz`（AD 域快照），系统自动识别；
- 或直接点击 **「全场景联合演练 (AD + 3台主机)」** 一键体验完整功能。

> 注意：不要直接双击 `web/index.html`（那是 Vite 开发源码模板）。修改前端源码后重新生成 `bloodog.html`：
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

## 二、核心分析模块（Phase 1 已交付）

1. **AD 域安全分析**
   - 态势总览、**全局纵览（分区容器卡片 + 智能收敛 `+N` 气泡）**、关系图谱（智能二维分块排版 + ACL 降噪筛选 + A→B 路径追踪）、18 项安全规则审计、资产明细；
   - **AD 双快照基线对比 (Snapshot Diff)**：上传历史基线与当前快照比对，高亮新增高危 ACL、委派/预认证退化与特权组成员变动。
2. **主机与多机应急取证 (Host & Fleet Triage)**
   - **风险研判总览**：内置 17 项跨平台应急规则（Web 拉起 Shell、内存驻留已删进程、混淆 PowerShell、C2 外联、横向移动、`/etc/ld.so.preload`、WMI 订阅、UID=0 影子后门、SSH/RDP 爆破、清除审计日志 `1102` 等）；
   - **交互式进程树**：父子层级折叠、可疑链过滤、一键解码编码 PowerShell；
   - **进程 ↔ 端口 ↔ 远端 IP 通信拓扑图**：区分公网外联与内网横向，点击 IP 一键跨全证据反查；
   - **持久化与账号体检**：Cron / Systemd / 计划任务 / 服务 / Registry Run / WMI / Launchd / SSH Keys / 特权账号 / 临时目录可疑文件；
   - **统一攻击时间线**：将进程启动、登录、命令历史、持久化变更、文件落地与安全事件按时间正序还原；
   - **多机稀有度对比 (Fleet Stacking)**：一次拖入多台主机 `.zip`，自动折叠共性正常基线，把只在单台机器出现的异常进程、持久化、外联与账号置顶标红。
3. **跨模块案情故事板 (Investigation Storyboard)**
   - 在 AD 风险、基线 Diff、主机告警、进程树、持久化、时间线的任意线索旁点 **「📌 钉到案情线」**，标注 MITRE 战术阶段与调查批注，自动生成可视化杀伤链，一键导出交付级 **HTML / Markdown 复盘报告**。
4. **离线应急随身工具箱 (IR Quick Tools)**
   - **智能载荷解码器**（自动识别 PowerShell `-enc` UTF-16LE、Base64、Gzip+Base64、URL、Hex、`\uXXXX`）；
   - **IOC 批量提取与跨证据全局反查**（自动还原 `hxxp` / `[.]`，区分公网/内网 IP，一键跨 AD 快照与全部主机反查命中线索）；
   - **离线速查手册**（Windows 高频 Event ID + 域渗透重点监控端口）。
