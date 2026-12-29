/**
 * All 4 single-file read-only collectors embedded directly into the SPA bundle via Vite ?raw.
 * Allows users to download or copy any collector directly from BloodDog (even 100% air-gapped on file://)
 * without needing to clone the repository or visit external URLs first!
 */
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
    summary: '只读采集运行进程树（含 /proc/exe 已删进程检测）、网络连接、Cron/Systemd/SSH Key/ld.so.preload 持久化、特权账号、登录历史、Shell 命令记录及 /tmp 可疑文件。',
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
    summary: '只读采集进程树与命令行、TCP/UDP 外联与监听、计划任务/服务/注册表 Run/WMI 事件订阅、本地管理员、近 7 天高危安全与 PowerShell 日志（4624/4625/4698/4720/7045/1102/4104）及历史命令。',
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
    summary: '只读采集进程与路径、lsof 外联会话、LaunchAgents / LaunchDaemons / Cron / SSH Keys / Login Items 持久化、管理员账号、近期登录与 zsh/bash 历史。',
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
