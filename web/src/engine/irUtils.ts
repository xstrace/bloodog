import { gunzipSync, strFromU8 } from 'fflate';
import type { ADSnapshot } from '../types/snapshot';
import type { HostTriageSnapshot } from '../types/triage';
import { isPrivateIp } from './hostRules';

export interface DecodeCandidate {
  method: string;
  output: string;
  confidence: 'high' | 'medium';
}

function base64ToBytes(b64: string): Uint8Array {
  const cleaned = b64.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
  const pad = cleaned.length % 4 === 0 ? '' : '='.repeat(4 - (cleaned.length % 4));
  const bin = atob(cleaned + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function isMostlyPrintable(str: string): boolean {
  if (!str || str.length === 0) return false;
  let printable = 0;
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if ((code >= 32 && code <= 126) || code === 9 || code === 10 || code === 13 || code >= 0x4e00) {
      printable++;
    }
  }
  return printable / str.length > 0.78;
}

/**
 * Multi-format offline IR payload decoder:
 * handles PowerShell -enc (UTF-16LE Base64), standard Base64, Gzip+Base64, URL encoding, Hex, and \uXXXX.
 */
export function smartDecodePayload(input: string): DecodeCandidate[] {
  const raw = input.trim();
  if (!raw) return [];
  const results: DecodeCandidate[] = [];

  // Extract inline PowerShell -enc <base64> token automatically if full command line was pasted!
  const psEncMatch = /(?:-e|-ec|-enc|-encodedcommand)\s+([A-Za-z0-9+/=_-]{12,})/i.exec(raw);
  const b64Candidate = psEncMatch ? psEncMatch[1] : raw;

  // 1. Try Base64 decodings (UTF-16LE PowerShell, Gzip+Base64, UTF-8)
  if (/^[A-Za-z0-9+/=_\-\s]{8,}$/.test(b64Candidate)) {
    try {
      const bytes = base64ToBytes(b64Candidate);

      // Gzip magic 0x1f 0x8b
      if (bytes.length > 4 && bytes[0] === 0x1f && bytes[1] === 0x8b) {
        try {
          const unzipped = strFromU8(gunzipSync(bytes));
          if (isMostlyPrintable(unzipped)) {
            results.push({ method: 'Base64 + Gzip 解压', output: unzipped, confidence: 'high' });
          }
        } catch {}
      }

      // PowerShell UTF-16LE (lots of alternating 0x00 bytes on odd indices)
      if (bytes.length >= 4 && bytes.length % 2 === 0) {
        let zeroOdd = 0;
        for (let i = 1; i < bytes.length; i += 2) {
          if (bytes[i] === 0) zeroOdd++;
        }
        if (zeroOdd / (bytes.length / 2) > 0.55) {
          const utf16 = new TextDecoder('utf-16le').decode(bytes);
          if (isMostlyPrintable(utf16)) {
            results.push({
              method: 'PowerShell -enc (Base64 → UTF-16LE)',
              output: utf16,
              confidence: 'high',
            });
          }
        }
      }

      // Standard UTF-8 Base64
      const utf8 = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
      if (isMostlyPrintable(utf8) && !results.some((r) => r.output === utf8)) {
        results.push({ method: 'Base64 → UTF-8', output: utf8, confidence: 'high' });
      }
    } catch {}
  }

  // 2. URL Decode
  if (/%[0-9A-Fa-f]{2}/.test(raw)) {
    try {
      const decoded = decodeURIComponent(raw.replace(/\+/g, ' '));
      if (decoded !== raw) {
        results.push({ method: 'URL 解码', output: decoded, confidence: 'high' });
      }
    } catch {}
  }

  // 3. Hex Decode (\x41\x42 or 0x4142 or pure hex string)
  const hexClean = raw.replace(/(\\x|0x|\s|:|-)/gi, '');
  if (hexClean.length >= 6 && hexClean.length % 2 === 0 && /^[0-9a-f]+$/i.test(hexClean)) {
    const bytes = new Uint8Array(hexClean.length / 2);
    for (let i = 0; i < hexClean.length; i += 2) {
      bytes[i / 2] = parseInt(hexClean.slice(i, i + 2), 16);
    }
    const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
    if (isMostlyPrintable(text)) {
      results.push({ method: 'Hex → UTF-8', output: text, confidence: 'medium' });
    }
  }

  // 4. Unicode \uXXXX escape decode
  if (/\\u[0-9a-fA-F]{4}/.test(raw)) {
    const decoded = raw.replace(/\\u([0-9a-fA-F]{4})/g, (_, h) =>
      String.fromCharCode(parseInt(h, 16)),
    );
    if (decoded !== raw) {
      results.push({ method: 'Unicode \\uXXXX 解码', output: decoded, confidence: 'high' });
    }
  }

  return results;
}

export interface ExtractedIOCs {
  publicIps: string[];
  privateIps: string[];
  domains: string[];
  urls: string[];
  hashes: string[];
  emails: string[];
}

export function extractIOCs(text: string): ExtractedIOCs {
  // Defang support: hxxp -> http, [.] -> .
  const normalized = text
    .replace(/hxxps?:\/\//gi, (m) => m.toLowerCase().replace('hxxp', 'http'))
    .replace(/\[\.\]/g, '.');

  const uniq = (arr: string[]) => Array.from(new Set(arr)).sort();

  const rawIps = normalized.match(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g) || [];
  const publicIps = uniq(rawIps.filter((ip) => !isPrivateIp(ip)));
  const privateIps = uniq(rawIps.filter((ip) => isPrivateIp(ip)));

  const urls = uniq(normalized.match(/https?:\/\/[^\s"'<>)\]]+/gi) || []);
  const emails = uniq(normalized.match(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g) || []);
  const hashes = uniq(normalized.match(/\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b/g) || []);
  const rawDomains =
    normalized.match(/\b(?:[a-zA-Z0-9-]{1,63}\.)+(?:com|net|org|cn|io|local|corp|gov|edu|xyz|top|cc|ru|de|uk|info|biz|me|vip|cloud|internal)\b/gi) || [];
  const domains = uniq(
    rawDomains.map((d) => d.toLowerCase()).filter((d) => !emails.some((e) => e.toLowerCase().endsWith('@' + d))),
  );

  return { publicIps, privateIps, domains, urls, hashes, emails };
}

export interface CrossEvidenceHit {
  source: string;
  module: 'AD' | 'HOST';
  location: string;
  snippet: string;
}

/**
 * Hunt a single IOC / keyword across ALL loaded AD snapshots & Host Triage packages simultaneously!
 */
export function huntAcrossAllEvidence(
  needle: string,
  adSnapshot: ADSnapshot | null,
  hosts: HostTriageSnapshot[],
): CrossEvidenceHit[] {
  const q = needle.trim().toLowerCase();
  if (!q) return [];
  const hits: CrossEvidenceHit[] = [];

  if (adSnapshot) {
    for (const n of adSnapshot.nodes) {
      const hay = `${n.name} ${n.sid || ''} ${n.distinguishedName} ${JSON.stringify(n.properties)}`.toLowerCase();
      if (hay.includes(q)) {
        hits.push({
          source: `AD: ${adSnapshot.metadata.domain}`,
          module: 'AD',
          location: `${n.type} · ${n.name}`,
          snippet: n.properties.description || n.distinguishedName || n.sid || '',
        });
      }
    }
  }

  for (const h of hosts) {
    const src = `主机: ${h.metadata.hostname} (${h.metadata.ips[0] || h.metadata.os})`;
    if (h.metadata.ips.some((ip) => ip.toLowerCase().includes(q)) || h.metadata.hostname.toLowerCase().includes(q)) {
      hits.push({ source: src, module: 'HOST', location: '主机元数据', snippet: `${h.metadata.hostname} (${h.metadata.ips.join(', ')})` });
    }
    for (const p of h.processes) {
      if (`${p.name} ${p.exe} ${p.cmdline} ${p.user}`.toLowerCase().includes(q)) {
        hits.push({ source: src, module: 'HOST', location: `进程 PID ${p.pid} (${p.name})`, snippet: p.cmdline });
      }
    }
    for (const c of h.connections) {
      if (`${c.localIp}:${c.localPort} ${c.remoteIp}:${c.remotePort} ${c.processName}`.toLowerCase().includes(q)) {
        hits.push({ source: src, module: 'HOST', location: `网络连接 (${c.state})`, snippet: `${c.processName} ${c.localIp}:${c.localPort} → ${c.remoteIp}:${c.remotePort}` });
      }
    }
    for (const per of h.persistence) {
      if (`${per.name} ${per.path} ${per.command} ${per.user}`.toLowerCase().includes(q)) {
        hits.push({ source: src, module: 'HOST', location: `持久化 (${per.category})`, snippet: `${per.name}: ${per.command}` });
      }
    }
    for (const l of h.logins) {
      if (`${l.user} ${l.sourceIp} ${l.detail}`.toLowerCase().includes(q)) {
        hits.push({ source: src, module: 'HOST', location: `登录记录 (${l.status})`, snippet: `${l.user} from ${l.sourceIp} (${l.method})` });
      }
    }
    for (const cmd of h.commands) {
      if (`${cmd.user} ${cmd.command}`.toLowerCase().includes(q)) {
        hits.push({ source: src, module: 'HOST', location: `历史命令 (${cmd.user})`, snippet: cmd.command });
      }
    }
    for (const ev of h.events) {
      if (`${ev.eventId} ${ev.user} ${ev.sourceIp} ${ev.summary} ${ev.detail}`.toLowerCase().includes(q)) {
        hits.push({ source: src, module: 'HOST', location: `事件 [${ev.source} ${ev.eventId}]`, snippet: ev.summary });
      }
    }
    for (const f of h.suspiciousFiles) {
      if (`${f.path} ${f.owner} ${f.reason}`.toLowerCase().includes(q)) {
        hits.push({ source: src, module: 'HOST', location: '可疑文件', snippet: `${f.path} (${f.reason})` });
      }
    }
  }

  return hits.slice(0, 120);
}

export const WINDOWS_EVENT_CHEATSHEET: Array<{ id: string; category: string; title: string; meaning: string }> = [
  { id: '4624', category: '登录认证', title: '账户成功登录', meaning: '重点看 LogonType：3=网络/SMB横向，10=RDP远程桌面，9=NewCredentials(RunAs/PtH)' },
  { id: '4625', category: '登录认证', title: '账户登录失败', meaning: '高频集中触发 = 密码喷洒或 SSH/RDP 爆破' },
  { id: '4768', category: 'Kerberos', title: '请求 TGT 票据', meaning: '查 AS-REP Roasting（无预认证）或异常加密类型 0x17(RC4)' },
  { id: '4769', category: 'Kerberos', title: '请求 TGS 服务票据', meaning: '单账号短时请求多个 SPN + RC4(0x17) = 典型 Kerberoasting' },
  { id: '4776', category: 'NTLM', title: '域控校验 NTLM 凭据', meaning: '定位老旧应用或 Pass-the-Hash NTLM 认证源头' },
  { id: '4662', category: 'AD 权限', title: '对 AD 对象执行操作', meaning: '含 Replication GUID (1131f6aa/1131f6ad) = DCSync 域复制攻击' },
  { id: '5136', category: 'AD 权限', title: '目录服务对象已修改', meaning: '监控 RBCD、Shadow Credentials、SPN、GPO、DACL 篡改' },
  { id: '4720', category: '账号变更', title: '创建用户账户', meaning: '排查非法新建影子/后门账号' },
  { id: '4723', category: '账号变更', title: '尝试更改自己密码', meaning: '用户凭旧密码修改自身口令' },
  { id: '4724', category: '账号变更', title: '强制重置他人密码', meaning: '管理员重置或 ForceChangePassword 权限滥用（高敏）' },
  { id: '4725', category: '账号变更', title: '禁用用户账户', meaning: '确认合法停用还是攻击者干扰运维账户' },
  { id: '4728 / 4732', category: '特权组', title: '成员加入全局/本地安全组', meaning: '监控 Domain Admins / Administrators 提权加组' },
  { id: '7045 / 4697', category: '持久化', title: '安装新系统服务', meaning: 'PsExec / SMBExec / 恶意服务驻留的核心铁证' },
  { id: '4698', category: '持久化', title: '创建计划任务', meaning: '攻击者横向执行与持久化最常用手段之一' },
  { id: '4104', category: 'PowerShell', title: 'PowerShell 脚本块日志', meaning: '捕获去混淆后的真实内存执行脚本' },
  { id: '1102 / 104', category: '反取证', title: '安全/系统审计日志被清除', meaning: '极高危！攻击者尝试抹除入侵痕迹' },
];

export const AD_PORTS_CHEATSHEET: Array<{ port: string; proto: string; risk: string }> = [
  { port: '88', proto: 'Kerberos', risk: 'Kerberoasting / AS-REP / 黄金白银票据 / 委派' },
  { port: '389 / 636', proto: 'LDAP / LDAPS', risk: '全域信息收集 / ACL・RBCD・ShadowCred 篡改' },
  { port: '445', proto: 'SMB', risk: 'PsExec / PtH / 命名管道横向 / PetitPotam 强制认证' },
  { port: '135 + 49152-65535', proto: 'MS-RPC', risk: 'DCSync (MS-DRSR) / WMI / DCOM / 计划任务' },
  { port: '5985 / 5986', proto: 'WinRM', risk: 'PowerShell Remoting / Evil-WinRM 批量控制' },
  { port: '3389', proto: 'RDP', risk: '远程桌面横向移动 / Restricted Admin PtH' },
  { port: '5355 / 137-139', proto: 'LLMNR / NetBIOS', risk: '内网广播投毒 (Responder) 窃取 NTLMv2' },
  { port: '80 / 443', proto: 'HTTP / ADCS', risk: 'ADCS ESC8 NTLM 中继签发域管证书' },
];
