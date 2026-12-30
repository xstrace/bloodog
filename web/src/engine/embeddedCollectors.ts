/**
 * All 4 single-file read-only collectors embedded directly into the SPA bundle via Vite ?raw.
 * Allows users to download or copy any collector directly from BloodDog (even 100% air-gapped on file://)
 * without needing to clone the repository or visit external URLs first!
 */
import { gzipSync, strToU8 } from 'fflate';
import triageLinuxRaw from '../../../collectors/triage_linux.sh?raw';
import triageWindowsRaw from '../../../collectors/triage_windows.ps1?raw';
import triageMacosRaw from '../../../collectors/triage_macos.sh?raw';
import adCollectRaw from '../../../collectors/ad_collect.py?raw';

export type CollectorId = 'linux' | 'windows' | 'macos' | 'ad';

export interface EmbeddedCollectorSpec {
  id: CollectorId;
  platform: string;
  fileName: string;
  runCommand: string;
  altCommand?: string;
  requirements: string;
  outputPattern: string;
  summary: string;
  content: string;
  sizeKb: number;
}

export const EMBEDDED_COLLECTORS: Record<CollectorId, EmbeddedCollectorSpec> = {
  linux: {
    id: 'linux',
    platform: 'Linux',
    fileName: 'triage_linux.sh',
    runCommand: 'sudo bash triage_linux.sh',
    altCommand: 'bash triage_linux.sh   # 无 root 也可运行，自动跳过无权限项',
    requirements: '零依赖纯 Bash（无需 Python / jq）',
    outputPattern: 'triage_<主机名>_<时间戳>.zip',
    summary: 'v2.0 只读采集：主机画像（硬件/CPU/内存/网卡/MAC/网关/DNS/ARP/磁盘/安全基线）+ 运行进程树（含已删进程）+ 网络连接 + Cron/Systemd/SSH Key 持久化 + 特权账号 + 登录/命令历史与可疑文件。',
    content: triageLinuxRaw,
    sizeKb: Math.max(1, Math.round(triageLinuxRaw.length / 1024)),
  },
  windows: {
    id: 'windows',
    platform: 'Windows',
    fileName: 'triage_windows.ps1',
    runCommand: 'powershell -ExecutionPolicy Bypass -File triage_windows.ps1',
    altCommand: '# 建议以管理员身份打开 PowerShell 运行以采集完整安全日志与进程命令行',
    requirements: '零依赖原生 PowerShell 5.1 / 7',
    outputPattern: 'triage_<主机名>_<时间戳>.zip',
    summary: 'v2.0 只读采集：主机画像（硬件/网卡/MAC/网关/DNS/ARP/磁盘/Defender与防火墙基线）+ 进程树 + TCP/UDP 外联 + 计划任务/服务/Run/WMI 持久化 + 近 7 天高危安全与 PowerShell 日志。',
    content: triageWindowsRaw,
    sizeKb: Math.max(1, Math.round(triageWindowsRaw.length / 1024)),
  },
  macos: {
    id: 'macos',
    platform: 'macOS',
    fileName: 'triage_macos.sh',
    runCommand: 'sudo bash triage_macos.sh',
    altCommand: 'bash triage_macos.sh   # 普通用户亦可采集当前用户态证据',
    requirements: '零依赖纯 Bash（macOS 原生命令）',
    outputPattern: 'triage_<主机名>_<时间戳>.zip',
    summary: 'v2.0 只读采集：macOS 主机画像（型号/序列号/硬件/全网卡 MAC&IP/网关/DNS/ARP/磁盘/SIP+Gatekeeper+FileVault+防火墙基线）+ 进程与 lsof 外联 + LaunchAgents/Daemons/Cron/SSH 持久化 + 登录与历史命令。',
    content: triageMacosRaw,
    sizeKb: Math.max(1, Math.round(triageMacosRaw.length / 1024)),
  },
  ad: {
    id: 'ad',
    platform: 'Active Directory',
    fileName: 'ad_collect.py',
    runCommand: 'pip install ldap3 && python3 ad_collect.py',
    altCommand: 'python3 ad_collect.py --dc <域控IP> -d <域名> -u <账号> -p <密码>',
    requirements: 'Python 3.8+ 与 ldap3（支持 Linux / macOS / Windows 跨平台运行）',
    outputPattern: 'ad_<域名>_<时间戳>.json.gz',
    summary: '单文件只读 AD 域采集器（无参数运行直接进入中文交互向导），强制 read_only=True + 分页限流 + 请求超时，采集用户/组/计算机/OU/GPO/信任关系/关键 ACL 与委派配置，绝不修改 AD 域。',
    content: adCollectRaw,
    sizeKb: Math.max(1, Math.round(adCollectRaw.length / 1024)),
  },
};

export function downloadCollectorScript(id: CollectorId) {
  const spec = EMBEDDED_COLLECTORS[id];
  const blob = new Blob([spec.content], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = spec.fileName;
  a.click();
  URL.revokeObjectURL(url);
}

export interface TerminalOneLinerResult {
  command: string;
  preview: string;
  charCount: number;
  lineCount: number;
  sizeKb: string;
  recommended: boolean;
  note: string;
}

function uint8ToBase64(bytes: Uint8Array): string {
  let bin = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

function wrapLines(s: string, width = 76): string[] {
  const out: string[] = [];
  for (let i = 0; i < s.length; i += width) {
    out.push(s.slice(i, i + width));
  }
  return out;
}

/**
 * Build a safe, copy-pasteable terminal runner (gzip + 76-char wrapped Base64 heredoc):
 * - Avoids Linux/macOS 4096-byte TTY canonical single-line buffer truncation (MAX_CANON)
 * - Avoids Windows 8191-byte single-line command truncation via PowerShell @'...'@ here-string
 * - Writes to a temporary script before executing `sudo bash` so interactive sudo password prompts work cleanly!
 * - Automatically deletes the temporary script on exit.
 */
export function buildTerminalOneLiner(
  id: CollectorId,
  options: { useSudo?: boolean } = {},
): TerminalOneLinerResult {
  const spec = EMBEDDED_COLLECTORS[id];
  const useSudo = options.useSudo !== false;
  const gz = gzipSync(strToU8(spec.content), { level: 9 });
  const b64 = uint8ToBase64(gz);
  const lines = wrapLines(b64, 76);
  const body = lines.join('\n');

  let command = '';
  let preview = '';
  let note = '';

  if (id === 'linux') {
    const runner = useSudo ? 'sudo bash /tmp/.bd_triage.sh' : 'bash /tmp/.bd_triage.sh';
    const head = `base64 -d <<'BLOODOG_EOF' | gzip -dc > /tmp/.bd_triage.sh && ${runner}; rm -f /tmp/.bd_triage.sh`;
    command = `${head}\n${body}\nBLOODOG_EOF\n`;
    preview = `${head}\n${lines[0]}\n# ... 共 ${lines.length} 行 gzip+base64（每行 ≤ 76 字符，避开终端 4KB 单行限制） ...\nBLOODOG_EOF`;
    note = '已按每行 76 字符折行，直接粘贴到 SSH / Bash 终端回车即跑；支持 sudo 交互输密码，跑完自动清理临时脚本。';
  } else if (id === 'macos') {
    const runner = useSudo ? 'sudo bash /tmp/.bd_triage.sh' : 'bash /tmp/.bd_triage.sh';
    const head = `base64 -D <<'BLOODOG_EOF' | gzip -dc > /tmp/.bd_triage.sh && ${runner}; rm -f /tmp/.bd_triage.sh`;
    command = `${head}\n${body}\nBLOODOG_EOF\n`;
    preview = `${head}\n${lines[0]}\n# ... 共 ${lines.length} 行 gzip+base64（每行 ≤ 76 字符，适配 macOS Terminal / iTerm2） ...\nBLOODOG_EOF`;
    note = 'macOS 原生 base64 -D + gzip 零依赖，直接粘贴到 Terminal / iTerm2 回车即可（支持 sudo 输密码，跑完自动删临时文件）。';
  } else if (id === 'windows') {
    const tail = `'@ -replace '\\s',''\n$ms=New-Object IO.MemoryStream(,[Convert]::FromBase64String($b));$gs=New-Object IO.Compression.GZipStream($ms,[IO.Compression.CompressionMode]::Decompress);$sr=New-Object IO.StreamReader($gs,[Text.Encoding]::UTF8);$p="$env:TEMP\\bd_triage.ps1";[IO.File]::WriteAllText($p,$sr.ReadToEnd(),[Text.Encoding]::UTF8);powershell -NoProfile -ExecutionPolicy Bypass -File $p;Remove-Item $p -Force -EA SilentlyContinue\n`;
    command = `$b=@'\n${body}\n${tail}`;
    preview = `$b=@'\n${lines[0]}\n# ... 共 ${lines.length} 行 gzip+base64（多行 Here-String，绕过 8KB 单行限制） ...\n'@ -replace '\\s',''\n... 自动解压执行后清理 %TEMP%\\bd_triage.ps1`;
    note = '请粘贴到 Windows PowerShell（建议管理员权限）回车运行，不要粘贴到老旧 CMD 窗口。';
  } else {
    const head = `base64 -d <<'BLOODOG_EOF' | gzip -dc > /tmp/.bd_ad.py && python3 /tmp/.bd_ad.py; rm -f /tmp/.bd_ad.py`;
    command = `${head}\n${body}\nBLOODOG_EOF\n`;
    preview = `${head}\n${lines[0]}\n# ... 共 ${lines.length} 行 gzip+base64（约 ${(command.length / 1024).toFixed(1)} KB） ...\nBLOODOG_EOF`;
    note = 'AD 采集器体积略大（~31 KB），终端粘贴可用，但更推荐直接下载 ad_collect.py 文件运行。';
  }

  return {
    command,
    preview,
    charCount: command.length,
    lineCount: command.split('\n').length,
    sizeKb: (command.length / 1024).toFixed(1),
    recommended: id !== 'ad',
    note,
  };
}
