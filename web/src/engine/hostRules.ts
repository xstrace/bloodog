import type {
  HostFinding,
  HostSeverity,
  HostTriageSnapshot,
  StackingItem,
  TimelineEntry,
} from '../types/triage';

export function isPrivateIp(rawIp: string): boolean {
  if (!rawIp) return true;
  let ip = rawIp.trim();
  if (ip.startsWith('[') && ip.endsWith(']')) ip = ip.slice(1, -1);
  if (/^::ffff:/i.test(ip)) ip = ip.slice(7);
  const pct = ip.indexOf('%');
  if (pct > 0) ip = ip.slice(0, pct);
  const low = ip.toLowerCase();
  if (
    low === '0.0.0.0' ||
    low === '::' ||
    low === '::1' ||
    low === 'localhost' ||
    low === '*' ||
    low === '-' ||
    low.startsWith('127.') ||
    low.startsWith('10.') ||
    low.startsWith('192.168.') ||
    low.startsWith('169.254.') ||
    low.startsWith('fe80:') ||
    low.startsWith('fc') ||
    low.startsWith('fd')
  ) {
    return true;
  }
  const m = /^172\.(\d+)\./.exec(low);
  if (m) {
    const second = Number(m[1]);
    if (second >= 16 && second <= 31) return true;
  }
  // RFC 6598 Shared Address Space (CGNAT / Tailscale / Overlay 100.64.0.0/10)
  const m100 = /^100\.(\d+)\./.exec(low);
  if (m100) {
    const second = Number(m100[1]);
    if (second >= 64 && second <= 127) return true;
  }
  return false;
}

const WEB_APP_PARENTS = /^(nginx|apache2?|httpd|php-fpm.*|w3wp\.exe|tomcat.*|java|node|ruby|gunicorn|uwsgi|sqlservr\.exe|mysqld|postgres)$/i;
const SHELL_PROCS = /^(sh|bash|dash|zsh|ash|ksh|cmd\.exe|powershell\.exe|pwsh|nc|ncat|netcat|socat|python3?|perl|php|curl|wget|certutil\.exe|mshta\.exe|rundll32\.exe|regsvr32\.exe)$/i;
const C2_PORTS = new Set([4444, 4445, 5555, 1337, 8443, 8081, 9001, 9999, 3333, 14444, 6666, 6667]);
const LATERAL_PORTS = new Set([445, 135, 5985, 5986, 3389, 22, 88, 389, 636, 1433]);
const VOLATILE_PATH_RE = /(\/tmp\/|\/dev\/shm\/|\/var\/tmp\/|\\Users\\Public\\|\\Windows\\Temp\\|\\AppData\\Local\\Temp\\)/i;
const OBFUSCATED_PS_RE = /(-enc(odedcommand)?\s+[A-Za-z0-9+/=]{16,}|FromBase64String|DownloadString|Invoke-Expression|\bIEX\b|Net\.WebClient|-w\s+hidden|-windowstyle\s+hidden)/i;
const SUSPICIOUS_PERSIST_RE = /(curl\s+.*\|\s*(ba)?sh|wget\s+.*\|\s*(ba)?sh|\/dev\/tcp\/|\/tmp\/|\/dev\/shm\/|\\Users\\Public\\|\\Temp\\|-enc\s+|powershell.*hidden|base64\s+-d|nc\s+-e|backdoor|kali|libhide)/i;
const ANTI_FORENSIC_RE = /(wevtutil\s+cl|history\s+-c|rm\s+-rf?\s+\/var\/log|Clear-EventLog|unset\s+HISTFILE)/i;
const DANGEROUS_CMD_RE = /(curl\s+.*\|\s*(ba)?sh|\/dev\/tcp\/|useradd\s+.*-u\s*0|net\s+user\s+.*\/add|net\s+localgroup\s+administrators|\/etc\/shadow|mimikatz|procdump|chmod\s+\+x\s+\/tmp|rm\s+-f\s+\/tmp\/\.)/i;

export interface HostAuditSummary {
  findings: HostFinding[];
  findingsByHost: Map<string, HostFinding[]>;
  suspiciousPidsByHost: Map<string, Set<number>>;
  timeline: TimelineEntry[];
  stacking: StackingItem[];
  scoreByHost: Map<string, number>;
}

export function analyzeHostFleet(hosts: HostTriageSnapshot[]): HostAuditSummary {
  const findings: HostFinding[] = [];
  const findingsByHost = new Map<string, HostFinding[]>();
  const suspiciousPidsByHost = new Map<string, Set<number>>();
  const timeline: TimelineEntry[] = [];
  const scoreByHost = new Map<string, number>();

  let fCounter = 0;
  const addFinding = (f: Omit<HostFinding, 'id'>) => {
    fCounter++;
    const full: HostFinding = { id: `hf_${fCounter}`, ...f };
    findings.push(full);
    const list = findingsByHost.get(f.hostId) || [];
    list.push(full);
    findingsByHost.set(f.hostId, list);
    if (f.pid) {
      const s = suspiciousPidsByHost.get(f.hostId) || new Set<number>();
      s.add(f.pid);
      suspiciousPidsByHost.set(f.hostId, s);
    }
  };

  for (const host of hosts) {
    findingsByHost.set(host.id, []);
    suspiciousPidsByHost.set(host.id, new Set<number>());
    const procByPid = new Map(host.processes.map((p) => [p.pid, p]));

    // --- 1. Process Rules ---
    for (const p of host.processes) {
      const parent = procByPid.get(p.ppid);
      const isWebChildShell =
        parent && WEB_APP_PARENTS.test(parent.name) && SHELL_PROCS.test(p.name);

      if (isWebChildShell) {
        addFinding({
          ruleId: 'HT-001',
          hostId: host.id,
          hostname: host.metadata.hostname,
          severity: 'critical',
          category: 'process',
          title: `Web/业务进程拉起异常 Shell：${parent.name} → ${p.name} (PID ${p.pid})`,
          evidence: `父进程: ${parent.name} (${parent.pid}) → 子进程: ${p.cmdline}`,
          remediation: '立即核查对应 Web 应用是否存在 Webshell、反序列化或命令注入漏洞，隔离主机并抓取该进程内存镜像。',
          pid: p.pid,
          timestamp: p.startTime,
        });
      }

      if (p.deleted || /\(deleted\)/i.test(p.exe)) {
        addFinding({
          ruleId: 'HT-002',
          hostId: host.id,
          hostname: host.metadata.hostname,
          severity: 'critical',
          category: 'process',
          title: `检测到无文件落地/已删除二进制仍在运行：${p.name} (PID ${p.pid})`,
          evidence: `exe=${p.exe} | cmdline=${p.cmdline}`,
          remediation: '典型内存驻留木马特征！切勿直接重启，先通过 /proc/<pid>/exe 备份样本再终止进程并排查持久化。',
          pid: p.pid,
          timestamp: p.startTime,
        });
      }

      if (OBFUSCATED_PS_RE.test(p.cmdline)) {
        addFinding({
          ruleId: 'HT-003',
          hostId: host.id,
          hostname: host.metadata.hostname,
          severity: 'critical',
          category: 'process',
          title: `检测到编码混淆 PowerShell 执行 (PID ${p.pid})`,
          evidence: p.cmdline,
          remediation: '点击进程树旁的「一键解码」还原实际载荷，排查其父进程、定时任务与外联目标 IP。',
          pid: p.pid,
          timestamp: p.startTime,
        });
      }

      if (VOLATILE_PATH_RE.test(p.exe) || VOLATILE_PATH_RE.test(p.cmdline)) {
        if (!p.deleted && !OBFUSCATED_PS_RE.test(p.cmdline)) {
          addFinding({
            ruleId: 'HT-004',
            hostId: host.id,
            hostname: host.metadata.hostname,
            severity: 'high',
            category: 'process',
            title: `可疑临时/公共目录执行进程：${p.name} (PID ${p.pid})`,
            evidence: `exe=${p.exe || '(empty)'} | cmdline=${p.cmdline}`,
            remediation: '核查该二进制文件来源、数字签名与哈希，清除恶意落地文件。',
            pid: p.pid,
            timestamp: p.startTime,
          });
        }
      }

      if (/\/dev\/tcp\/|socket\.socket\(|nc\s+-e|bash\s+-i/i.test(p.cmdline) && !isWebChildShell) {
        addFinding({
          ruleId: 'HT-005',
          hostId: host.id,
          hostname: host.metadata.hostname,
          severity: 'critical',
          category: 'process',
          title: `检测到交互式反弹 Shell / 套接字隧道命令：${p.name} (PID ${p.pid})`,
          evidence: p.cmdline,
          remediation: '立即阻断目标 IP 出站流量，追溯初始入侵入口并重置该主机及关联域账号凭据。',
          pid: p.pid,
          timestamp: p.startTime,
        });
      }
    }

    // --- 2. Network Rules ---
    for (const c of host.connections) {
      if (c.state === 'LISTEN' || !c.remoteIp || c.remoteIp === '0.0.0.0' || c.remoteIp === '::' || c.remoteIp === '*') {
        continue;
      }
      const proc = procByPid.get(c.pid);
      const pname = c.processName || proc?.name || `PID:${c.pid}`;
      const isExt = !isPrivateIp(c.remoteIp);
      const isSuspProc = suspiciousPidsByHost.get(host.id)?.has(c.pid) || SHELL_PROCS.test(pname);

      if (isExt && (C2_PORTS.has(c.remotePort) || isSuspProc)) {
        addFinding({
          ruleId: 'HT-006',
          hostId: host.id,
          hostname: host.metadata.hostname,
          severity: 'critical',
          category: 'network',
          title: `高危公网外联 / 疑似 C2 通道：${pname} → ${c.remoteIp}:${c.remotePort}`,
          evidence: `${c.proto.toUpperCase()} ${c.localIp}:${c.localPort} → ${c.remoteIp}:${c.remotePort} (PID ${c.pid}, ${proc?.cmdline || pname})`,
          remediation: `立即在出口防火墙封禁 ${c.remoteIp}，核查同网段其他主机是否也有外联此 IP。`,
          pid: c.pid,
          remoteIp: c.remoteIp,
        });
      } else if (!isExt && LATERAL_PORTS.has(c.remotePort) && isSuspProc) {
        addFinding({
          ruleId: 'HT-007',
          hostId: host.id,
          hostname: host.metadata.hostname,
          severity: 'high',
          category: 'network',
          title: `疑似内网横向移动连接：${pname} → ${c.remoteIp}:${c.remotePort}`,
          evidence: `${c.proto.toUpperCase()} ${c.localIp}:${c.localPort} → ${c.remoteIp}:${c.remotePort} (${proc?.cmdline || pname})`,
          remediation: `排查目标内网主机 ${c.remoteIp} 是否已被横向接管，建议同步采集目标主机的取证包做联合分析。`,
          pid: c.pid,
          remoteIp: c.remoteIp,
        });
      }
    }

    // --- 3. Persistence Rules ---
    for (const item of host.persistence) {
      if (item.category === 'preload') {
        addFinding({
          ruleId: 'HT-008',
          hostId: host.id,
          hostname: host.metadata.hostname,
          severity: 'critical',
          category: 'persistence',
          title: `发现 /etc/ld.so.preload 动态库劫持持久化`,
          evidence: `${item.path} → ${item.command}`,
          remediation: '这是极高危的 Linux 用户态 Rootkit 持久化手法！先备份 .so 样本，清空 /etc/ld.so.preload 并复查所有运行中进程。',
          timestamp: item.modifiedAt,
        });
      } else if (item.category === 'wmi') {
        addFinding({
          ruleId: 'HT-009',
          hostId: host.id,
          hostname: host.metadata.hostname,
          severity: 'critical',
          category: 'persistence',
          title: `发现 Windows WMI 永久事件订阅持久化：${item.name}`,
          evidence: `${item.path} → ${item.command}`,
          remediation: '使用 Get-CimInstance -Namespace root\\subscription 核查并删除恶意 Filter / Consumer / Binding。',
          timestamp: item.modifiedAt,
        });
      } else if (SUSPICIOUS_PERSIST_RE.test(item.command) || SUSPICIOUS_PERSIST_RE.test(item.name)) {
        addFinding({
          ruleId: 'HT-010',
          hostId: host.id,
          hostname: host.metadata.hostname,
          severity: 'critical',
          category: 'persistence',
          title: `高危持久化自启动项 (${item.category})：${item.name}`,
          evidence: `路径: ${item.path} | 执行内容: ${item.command}`,
          remediation: '确认非合法业务配置后立即禁用/移除该持久化项，并核查关联落地文件与创建账号。',
          timestamp: item.modifiedAt,
        });
      }
    }

    // --- 4. Local Shadow / Privileged Account Rules ---
    for (const u of host.users) {
      if (host.metadata.os === 'linux' && u.uid === '0' && u.username !== 'root') {
        addFinding({
          ruleId: 'HT-011',
          hostId: host.id,
          hostname: host.metadata.hostname,
          severity: 'critical',
          category: 'account',
          title: `发现非 root 的 UID=0 影子超级管理员账号：${u.username}`,
          evidence: `user=${u.username} uid=0 shell=${u.shell} home=${u.home}`,
          remediation: `立即锁定并删除非法后门账号 (usermod -L ${u.username} && userdel ${u.username})，审计 /etc/passwd 修改时间。`,
        });
      }
    }

    // --- 5. Login Brute-Force Rules ---
    const failedByIp = new Map<string, number>();
    const successIps = new Set<string>();
    for (const l of host.logins) {
      if (!l.sourceIp) continue;
      if (l.status === 'failed') {
        failedByIp.set(l.sourceIp, (failedByIp.get(l.sourceIp) || 0) + 1);
      } else {
        successIps.add(l.sourceIp);
      }
    }
    for (const [ip, cnt] of failedByIp.entries()) {
      if (cnt >= 5) {
        const breached = successIps.has(ip);
        addFinding({
          ruleId: 'HT-012',
          hostId: host.id,
          hostname: host.metadata.hostname,
          severity: breached ? 'critical' : 'high',
          category: 'account',
          title: `来源 IP ${ip} 触发高频登录爆破 (${cnt} 次失败${breached ? '且存在成功登录!' : ''})`,
          evidence: `攻击源 IP: ${ip} | 失败次数: ${cnt}`,
          remediation: '封禁爆破来源 IP，启用失败锁定与 SSH 密钥/MFA 认证，若已成功登录则立即视为沦陷排查。',
          remoteIp: ip,
        });
      }
    }

    // --- 6. Command History & Anti-Forensics ---
    for (const cmd of host.commands) {
      if (ANTI_FORENSIC_RE.test(cmd.command)) {
        addFinding({
          ruleId: 'HT-013',
          hostId: host.id,
          hostname: host.metadata.hostname,
          severity: 'critical',
          category: 'command',
          title: `检测到清除日志 / 反取证命令 (用户: ${cmd.user})`,
          evidence: cmd.command,
          remediation: '攻击者已尝试擦除踪迹！需立即结合周边设备（域控、跳板机、防火墙/NDR）与 Prefetch/文件系统时间线继续溯源。',
          timestamp: cmd.timestamp,
        });
      } else if (DANGEROUS_CMD_RE.test(cmd.command)) {
        addFinding({
          ruleId: 'HT-014',
          hostId: host.id,
          hostname: host.metadata.hostname,
          severity: 'high',
          category: 'command',
          title: `命令历史中发现高危操作 (用户: ${cmd.user})`,
          evidence: cmd.command,
          remediation: '结合时间戳核查该命令前后操作链路，确认是否为攻击者留下的落地下发、提权或建后门动作。',
          timestamp: cmd.timestamp,
        });
      }
    }

    // --- 7. Security Events (Event ID 1102/104/7045/4698/4720/4732/4104) ---
    for (const ev of host.events) {
      if (ev.eventId === '1102' || ev.eventId === '104') {
        addFinding({
          ruleId: 'HT-015',
          hostId: host.id,
          hostname: host.metadata.hostname,
          severity: 'critical',
          category: 'event',
          title: `安全审计日志已被清除 (Event ID ${ev.eventId})`,
          evidence: `${ev.summary} | ${ev.detail}`,
          remediation: '高置信度入侵掩盖信号，立即从集中日志/域控及磁盘未分配空间/Prefetch 补充取证。',
          timestamp: ev.timestamp,
        });
      } else if (ev.level === 'critical') {
        addFinding({
          ruleId: 'HT-016',
          hostId: host.id,
          hostname: host.metadata.hostname,
          severity: 'high',
          category: 'event',
          title: `高危系统安全事件 [${ev.source} ${ev.eventId}]：${ev.summary}`,
          evidence: ev.detail || ev.summary,
          remediation: '核查事件操作主体与对应时间点的网络会话、进程启动记录。',
          timestamp: ev.timestamp,
        });
      }
    }

    // --- 8. Suspicious Dropped Files ---
    if (host.suspiciousFiles.length > 0) {
      addFinding({
        ruleId: 'HT-017',
        hostId: host.id,
        hostname: host.metadata.hostname,
        severity: 'medium',
        category: 'file',
        title: `临时/上传/公共目录发现 ${host.suspiciousFiles.length} 个可疑落地文件`,
        evidence: host.suspiciousFiles.map((f) => `${f.path} (${f.reason})`).join(' ; '),
        remediation: '提取可疑文件计算 SHA256 做威胁情报核验与静态分析，确认恶意后留存样本并清理。',
        timestamp: host.suspiciousFiles[0]?.modifiedAt,
      });
    }

    // --- 9. Hosts File Hijack & Disabled Core Endpoint Protections ---
    const suspHosts = (host.networkConfig?.hostsEntries || []).filter((h) => h.suspicious);
    if (suspHosts.length > 0) {
      addFinding({
        ruleId: 'HT-018',
        hostId: host.id,
        hostname: host.metadata.hostname,
        severity: 'high',
        category: 'network',
        title: `Hosts 文件存在 ${suspHosts.length} 条疑似安全域名劫持/屏蔽条目`,
        evidence: suspHosts.map((h) => `${h.ip} -> ${h.hostnames.join(', ')}`).join(' ; '),
        remediation: '检查 /etc/hosts 或 drivers\\etc\\hosts，清理屏蔽安全软件更新或劫持业务域名的恶意条目。',
      });
    }
    const disabledCore = (host.securityControls || []).filter(
      (c) =>
        c.status === 'disabled' &&
        /(Defender|SIP|Gatekeeper|SELinux|SSH Root)/i.test(c.name),
    );
    if (disabledCore.length > 0) {
      addFinding({
        ruleId: 'HT-019',
        hostId: host.id,
        hostname: host.metadata.hostname,
        severity: 'high',
        category: 'event',
        title: `主机核心安全防护处于关闭状态 (${disabledCore.map((c) => c.name).join(' / ')})`,
        evidence: disabledCore.map((c) => `${c.name}: ${c.detail}`).join(' ; '),
        remediation: '核查是否被攻击者主动关闭防护（如 T1562.001 防御规避），尽快恢复实时防护与访问控制。',
      });
    }

    // --- Compute Host Risk Score (0-100) ---
    const hFindings = findingsByHost.get(host.id) || [];
    const wRisk =
      hFindings.filter((f) => f.severity === 'critical').length * 24 +
      hFindings.filter((f) => f.severity === 'high').length * 10 +
      hFindings.filter((f) => f.severity === 'medium').length * 4;
    scoreByHost.set(
      host.id,
      wRisk === 0 ? 100 : Math.max(5, Math.min(99, Math.round(100 * Math.exp(-wRisk / 110)))),
    );

    // --- Populate Unified Chronological Timeline ---
    const pushTime = (entry: Omit<TimelineEntry, 'id' | 'tsMs'>) => {
      const tsMs = entry.timestamp ? Date.parse(entry.timestamp) : NaN;
      if (Number.isNaN(tsMs)) return;
      timeline.push({
        id: `tl_${timeline.length + 1}`,
        tsMs,
        ...entry,
      });
    };

    for (const p of host.processes) {
      if (!p.startTime) continue;
      const isSusp = suspiciousPidsByHost.get(host.id)?.has(p.pid);
      // Keep recent processes or suspicious ones to keep timeline high-signal
      const ageDays = (Date.now() - Date.parse(p.startTime)) / 86400000;
      if (!isSusp && ageDays > 7) continue;
      pushTime({
        timestamp: p.startTime,
        hostId: host.id,
        hostname: host.metadata.hostname,
        kind: 'process',
        severity: isSusp ? 'critical' : 'info',
        title: `进程启动：${p.name} (PID ${p.pid})`,
        detail: p.cmdline,
        actor: p.user,
      });
    }
    for (const l of host.logins) {
      pushTime({
        timestamp: l.timestamp,
        hostId: host.id,
        hostname: host.metadata.hostname,
        kind: 'login',
        severity: l.status === 'failed' ? 'medium' : !isPrivateIp(l.sourceIp) ? 'high' : 'info',
        title: `${l.method.toUpperCase()} 登录${l.status === 'success' ? '成功' : '失败'}：${l.user}`,
        detail: l.detail,
        actor: l.user,
        sourceIp: l.sourceIp,
      });
    }
    for (const c of host.commands) {
      const isBad = ANTI_FORENSIC_RE.test(c.command) || DANGEROUS_CMD_RE.test(c.command);
      pushTime({
        timestamp: c.timestamp,
        hostId: host.id,
        hostname: host.metadata.hostname,
        kind: 'command',
        severity: isBad ? 'critical' : 'low',
        title: `终端命令 (${c.shell})`,
        detail: c.command,
        actor: c.user,
      });
    }
    for (const ev of host.events) {
      pushTime({
        timestamp: ev.timestamp,
        hostId: host.id,
        hostname: host.metadata.hostname,
        kind: 'event',
        severity: ev.level === 'critical' ? 'critical' : ev.level === 'warning' ? 'high' : 'info',
        title: `[${ev.source} ${ev.eventId}] ${ev.summary}`,
        detail: ev.detail,
        actor: ev.user,
        sourceIp: ev.sourceIp,
      });
    }
    for (const f of host.suspiciousFiles) {
      pushTime({
        timestamp: f.modifiedAt,
        hostId: host.id,
        hostname: host.metadata.hostname,
        kind: 'file',
        severity: 'high',
        title: `可疑文件落地：${f.path}`,
        detail: `${f.reason} (${f.mode}, ${f.size} bytes)`,
        actor: f.owner,
      });
    }
    for (const p of host.persistence) {
      if (!p.modifiedAt) continue;
      const isBad = p.category === 'preload' || p.category === 'wmi' || SUSPICIOUS_PERSIST_RE.test(p.command);
      const ageDays = (Date.now() - Date.parse(p.modifiedAt)) / 86400000;
      if (!isBad && ageDays > 14) continue;
      pushTime({
        timestamp: p.modifiedAt,
        hostId: host.id,
        hostname: host.metadata.hostname,
        kind: 'persistence',
        severity: isBad ? 'critical' : 'medium',
        title: `持久化变更 (${p.category})：${p.name}`,
        detail: `${p.path} → ${p.command}`,
        actor: p.user,
      });
    }
  }

  // Sort findings & timeline
  const sevRank: Record<HostSeverity, number> = { critical: 0, high: 1, medium: 2, low: 3 };
  findings.sort((a, b) => sevRank[a.severity] - sevRank[b.severity]);
  timeline.sort((a, b) => a.tsMs - b.tsMs);

  // --- Multi-Host Fleet Stacking (Least Frequency of Occurrence) ---
  const stacking: StackingItem[] = [];
  if (hosts.length >= 2) {
    const bucket = new Map<
      string,
      {
        category: StackingItem['category'];
        label: string;
        detail: string;
        hosts: Set<string>;
        suspicious: boolean;
      }
    >();

    const record = (
      category: StackingItem['category'],
      key: string,
      label: string,
      detail: string,
      hostname: string,
      suspicious: boolean,
    ) => {
      const fullKey = `${category}::${key}`;
      const existing = bucket.get(fullKey);
      if (existing) {
        existing.hosts.add(hostname);
        if (suspicious) existing.suspicious = true;
      } else {
        bucket.set(fullKey, {
          category,
          label,
          detail,
          hosts: new Set([hostname]),
          suspicious,
        });
      }
    };

    for (const h of hosts) {
      const hn = h.metadata.hostname;
      const suspPids = suspiciousPidsByHost.get(h.id) || new Set<number>();

      for (const p of h.processes) {
        record('process', `${p.name}|${p.exe}`, p.name, p.exe || p.cmdline, hn, suspPids.has(p.pid));
      }
      for (const per of h.persistence) {
        const isSusp = per.category === 'preload' || per.category === 'wmi' || SUSPICIOUS_PERSIST_RE.test(per.command);
        record('persistence', `${per.category}|${per.name}|${per.command}`, `[${per.category}] ${per.name}`, per.command, hn, isSusp);
      }
      for (const c of h.connections) {
        if (c.state === 'LISTEN') {
          record('listener', `${c.proto}:${c.localPort}|${c.processName}`, `${c.proto.toUpperCase()} :${c.localPort} (${c.processName})`, `${c.localIp}:${c.localPort}`, hn, false);
        } else if (c.remoteIp && c.remoteIp !== '0.0.0.0' && c.remoteIp !== '::') {
          const ext = !isPrivateIp(c.remoteIp);
          record('outbound', `${c.remoteIp}:${c.remotePort}`, `${c.remoteIp}:${c.remotePort}`, `进程: ${c.processName} (${ext ? '公网外联' : '内网连接'})`, hn, ext || C2_PORTS.has(c.remotePort));
        }
      }
      for (const u of h.users) {
        if (u.isPrivileged) {
          record('user', `${u.username}|${u.uid}`, `${u.username} (UID/SID: ${u.uid})`, `特权组: ${u.groups.join(', ')}`, hn, h.metadata.os === 'linux' && u.uid === '0' && u.username !== 'root');
        }
      }
    }

    const totalHosts = hosts.length;
    for (const [key, v] of bucket.entries()) {
      const hostCount = v.hosts.size;
      stacking.push({
        key,
        category: v.category,
        label: v.label,
        detail: v.detail,
        hosts: Array.from(v.hosts),
        hostCount,
        totalHosts,
        isRare: hostCount === 1,
        suspicious: v.suspicious,
      });
    }

    // Rarest + most suspicious first!
    stacking.sort(
      (a, b) =>
        Number(b.suspicious) - Number(a.suspicious) ||
        a.hostCount - b.hostCount ||
        a.label.localeCompare(b.label),
    );
  }

  return {
    findings,
    findingsByHost,
    suspiciousPidsByHost,
    timeline,
    stacking,
    scoreByHost,
  };
}
