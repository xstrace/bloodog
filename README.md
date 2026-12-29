# BloodDog — 轻量级 AD 域身份资产可视化安全分析工具

BloodDog 是一款**无后端、零数据库、严格只读**的轻量级 Active Directory 身份资产梳理与安全风险分析工具：

1. **跨平台 Python 只读采集器 (`collector/`)**：输入普通域账号密码，以只读分页方式通过 LDAPS/LDAP 从域控拉取目录资产与权限配置，导出压缩快照 `.json.gz`。
2. **纯浏览器可视化分析平台 (`web/`)**：上传本地快照文件，全量解析、图谱路径追踪、18 项安全风险检测和 HTML 报告导出均在浏览器内存中完成，无需部署 Neo4j。

---

## 一、快速启动浏览器分析端

### 方式 A：直接双击根目录的 `bloodog.html`（推荐，零环境依赖）

仓库根目录已直接附带编译好的单文件前端 **[`bloodog.html`](./bloodog.html)**（已内联全部 JS/CSS，并适配 `file://` 协议，兼容 macOS Safari / Chrome / Edge / Firefox）：

- **直接双击 `bloodog.html`** 即可在浏览器打开使用，无需安装 Node.js 或启动本地服务器。
- 注意：**不要**直接打开 `web/index.html`（那是 Vite 开发源码入口，直接双击会白屏）。

如需修改源码后重新编译更新 `bloodog.html`：

```bash
cd web
npm install
npm run build
cp dist/index.html ../bloodog.html
```

### 方式 B：开发调试模式

```bash
cd web
npm install
npm run dev
```

打开页面后：
- 可直接拖入采集器导出的 `.json.gz` / `.json` 文件；
- 也可点击页面右上角 **「立即体验模拟企业域快照」** 直接体验完整仪表盘、风险审计、交互式关系图谱与路径追踪功能。

---

## 二、使用 Python 采集器抓取真实 AD 快照

### 1. 安装依赖（跨平台 Linux / macOS / Windows）

```bash
pip install -r collector/requirements.txt
```

### 2. 采集命令示例

```bash
# 推荐：使用 LDAPS (636)，省略 -p 改为交互式隐藏输入密码
python3 collector/bloodog_collect.py \
  -d corp.local \
  --dc 10.0.0.10 \
  -u audit_user \
  -o corp_snapshot.json.gz

# 若测试域仅开放明文 LDAP (389)
python3 collector/bloodog_collect.py \
  -d corp.local \
  --dc 10.0.0.10 \
  -u "CORP\audit_user" \
  --plaintext \
  -o corp_snapshot.json.gz

# 离线生成逼真的模拟企业域快照（不连域控，适合测试与演示）
python3 collector/bloodog_collect.py --mock -o demo_snapshot.json.gz
```

### 3. 域控安全与稳定性保障（为什么不会把 AD 搞坏）

- **代码级强制只读**：`ldap3.Connection(..., read_only=True)`，库底层直接拒绝任何写入、修改或删除请求。
- **不扫描内网终端**：仅连接指定的单台域控（LDAP/LDAPS），不向任何办公机/服务器发起 SMB/RPC 探测。
- **低负载分页与限流**：默认每页仅拉取 `500` 条（`--page-size` 可调），页间默认间隔 `50ms`（`--delay` 可调），带严格超时与对象数量上限（`--max-objects`）。
- **普通只读域账号即可**：自动附带 `LDAP_SERVER_SD_FLAGS_OID (0x07)` 仅请求 Owner/Group/DACL，无需 Domain Admin 权限；自动处理超 1500 成员大群组的 Range Retrieval 分片读取。

---

## 三、核心分析功能

- **态势总览 (Dashboard)**：域安全评分与评级、资产全景统计、风险维度分布、Tier-0 暴露面雷达与最短提权链路速览。
- **全局纵览 (Global Explorer)**：
  - 将域内所有实体（Domain / OU / GPO / Trust / Group / Computer / User）统一呈现在**分区容器卡片拓扑**、**双翼脑图**或**放射星图**中；
  - 支持「组织架构视角 (OU)」与「安全组视角 (Group)」一键切换，并联动左侧**全域资产大纲树**；
  - 大容器自动按类型截断收敛为可点击展开的 **`+N` 折叠气泡**（优先保留 Tier-0 与高危对象），支持双击容器分组折叠/展开、按实体类型过滤以及**跨容器叠加高危 ACL/委派红线**。
- **关系图谱分析 (Graph Explorer)**：
  - 五大预设安全视角（Tier-0 提权路径 / 高危 ACL 拓扑 / Kerberos 委派 / GPO 与 OU 链 / 核心资产与信任），内置**智能二维分块排版**与大扇出自动同心圆展开；
  - 高危 ACL 拓扑内置**降噪筛选栏**（仅核心提权 / 仅指向 Tier-0 / 去继承 / 隐藏 Owns / 按授权主体聚焦 / Top N 展示上限）；
  - **A → B 最短路径追踪**、按需展开入向/出向控制关系、5 种布局切换及高清 PNG 导出。
- **安全风险审计 (Risks)**：内置 18 项 AD 安全规则（提权链路、DCSync、Tier-0 GPO 越权、无约束/约束/RBCD 委派、Kerberoasting、AS-REP、KRBTGT 超龄、LAPS 过度授权、信任缺少 SID Filtering、EOL 系统、僵尸账号等），一键联动图谱定位。
- **身份资产明细 (Assets)**：多维度筛选、标签快查、排序与 CSV 导出，以及一键生成离线 **HTML 安全评估报告**。
