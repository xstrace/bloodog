# BloodDog — 离线安全运营与应急响应可视化分析工作台

> **在线直接访问（GitHub Pages，100% 纯浏览器本地运行，CSP 严格禁用外发请求）：**  
> **https://xstrace.github.io/bloodog/**

BloodDog 是一款**零后端、零数据库、零外部依赖、严格离线（CSP `connect-src 'none'`）**的安全运营与应急响应分析工具，采用 **Apple macOS 左侧导航栏架构**（默认明亮浅色模式，支持一键切换暗黑模式），打开网页直达工作区，内置所有只读采集脚本供按需离线下载。

---

## 一、四大核心工作台模块

1. **文本分析（默认首页）**
   - **自动化多层解混淆瀑布流**：支持 Windows CMD `^` 脱字符、PowerShell 变量内联 / 反引号 / `-f` 格式化 / 字符串拼接 / `-EncodedCommand` UTF-16LE / `GzipStream` / `DeflateStream`、Bash `$'\x..'` / `${IFS}` / `base64 -d` / `rev`、HTML 实体、`String.fromCharCode` / Hex / URL；
   - **CyberChef 风格手动单步转换 + 0x01–0xFF 单字节 XOR 爆破**；
   - **结构化自动识别**：JWT 令牌解析（含 `alg: none` / 过期校验）、原始 SMTP 邮件头（RFC 2047 中文解码、SPF/DKIM/DMARC、路由跃点与仿冒检测）、Web 攻击（Log4Shell JNDI / SQLi / LFI / XSS / Webshell / 云密钥泄露）及全量 IOC（含一键脱敏 `[.]` 复制）；
   - **大文本防卡死保护**：超过 2 MB 实时拦截提示，长文本异步进度提示。
2. **文件分析（全格式深度静态解析）**
   - **邮件取证 (`.eml` / Outlook `.msg`)**：SPF/DKIM/DMARC 认证校验、`From`/`Return-Path`/`Reply-To` 伪造检测、Received 路由追踪、HTML 钓鱼链接域名伪装检测、安全纯文本预览、**内嵌附件提取与一键递归深度解剖**；
   - **Microsoft Office 与文档 (`.docx`/`.docm`/`.xlsx`/`.xlsm`/`.pptx`/`.pptm`/`.doc`/`.xls`/`.ppt`/`.rtf`/`.pdf`)**：元数据溯源、OLE2 CFBF 复合文档与 `vbaProject.bin` 宏流审计、远程模板注入 / Follina 检测、Excel `veryHidden` 隐藏表与 DDE 公式注入、RTF Equation.3 (CVE-2017-11882) 检测、PDF 主动标签与 `FlateDecode` 压缩流解压；
   - **Windows 快捷方式 (`.lnk`)**：二进制头与隐蔽窗口检测、命令行参数自动解混淆、**`TrackerDataBlock` 攻击者制作主机名 (MachineID) 溯源**；
   - **全平台二进制程序 (Windows PE / Linux ELF / macOS Mach-O & Universal Fat)**：架构、安全缓解特性、节区 RWX 与 64 分块熵值热图、导入表与高危 API 分类、PDB / Build-ID、Authenticode PKCS#7 证书与 **macOS `LC_CODE_SIGNATURE` (CodeDirectory + Entitlements XML)**；
   - **归档 / 图种 / 证书**：ZIP/JAR/APK 子文件递归分析、PNG/JPEG 尾部隐藏载荷（图种）提取、X.509 PEM/DER 证书解析；
   - **大文件防卡死与进度弹窗**：单文件硬上限 80 MB 拦截保护，分阶段异步进度弹窗，大文件智能抽样与 WebCrypto 硬件加速哈希（`file://` 自动无缝回退纯 JS 实现）。
3. **主机取证（Linux / Windows / macOS 多机应急）**
   - **内置单文件只读采集脚本一键离线下载**：无需提前拉取仓库，直接在页面点击下载 `triage_linux.sh` / `triage_windows.ps1` / `triage_macos.sh` 或复制命令发给目标机运行，再将 `.zip` 拖入分析；
   - 进程树、网络外联拓扑、持久化与账号体检、统一攻击时间线、多机稀有度对比 (Stacking)。
4. **AD 域安全**
   - **内置单文件 `ad_collect.py` 一键离线下载**（强制 `read_only=True` + 分页限流，无参数启动交互向导）；
   - 态势总览、Apple Freeform 风格全局纵览、Tier-0 提权关系图谱与 ACL 降噪筛选、18 项安全规则、资产明细与双快照基线对比 (Diff)。

---

## 二、离线使用与自动化测试

- **在线打开**：https://xstrace.github.io/bloodog/
- **离线双击**：直接双击根目录 [`bloodog.html`](./bloodog.html)（兼容 Safari / Chrome / Edge / Firefox，支持 `file://`）

```bash
# 重新编译单文件 bloodog.html
cd web && npm install && npm run build && cp dist/index.html ../bloodog.html

# 运行全部 44 项前端引擎与零外联 CSP 安全回归测试 (Vitest)
cd web && npm test

# 运行全部 12 项 Python 采集器单元测试 (unittest)
python3 -m unittest discover -s collector/tests -v
```
