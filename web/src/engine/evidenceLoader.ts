import { gunzipSync, strFromU8, unzipSync } from 'fflate';
import type { ADSnapshot } from '../types/snapshot';
import type { HostTriageSnapshot } from '../types/triage';
import { validateSnapshot as validateAdSnapshot } from './loader';

export type LoadedEvidence =
  | { kind: 'ad'; snapshot: ADSnapshot; filename: string }
  | { kind: 'host_triage'; snapshots: HostTriageSnapshot[]; filename: string };

export function validateHostTriage(raw: any, fallbackId?: string): HostTriageSnapshot {
  if (!raw || typeof raw !== 'object' || !raw.metadata) {
    throw new Error('主机取证快照缺少 metadata 字段。');
  }
  const m = raw.metadata;
  const hostname = String(m.hostname || fallbackId || 'unknown-host');
  const collectedAt = String(m.collectedAt || new Date().toISOString());
  const id = String(raw.id || `${hostname}_${collectedAt}`).replace(/[^A-Za-z0-9._-]/g, '_');

  return {
    id,
    schemaVersion: String(raw.schemaVersion || '1.0'),
    kind: 'host_triage',
    metadata: {
      tool: String(m.tool || 'BloodDog-Triage'),
      collectedAt,
      os: m.os === 'windows' || m.os === 'macos' ? m.os : 'linux',
      osVersion: String(m.osVersion || 'Unknown OS'),
      kernel: String(m.kernel || ''),
      hostname,
      domain: String(m.domain || ''),
      ips: Array.isArray(m.ips) ? m.ips.map(String) : [],
      currentUser: String(m.currentUser || ''),
      isElevated: Boolean(m.isElevated),
      uptime: String(m.uptime || ''),
      timezone: String(m.timezone || 'UTC'),
      warnings: Array.isArray(m.warnings) ? m.warnings.map(String) : [],
    },
    processes: Array.isArray(raw.processes) ? raw.processes : [],
    connections: Array.isArray(raw.connections) ? raw.connections : [],
    persistence: Array.isArray(raw.persistence) ? raw.persistence : [],
    users: Array.isArray(raw.users) ? raw.users : [],
    logins: Array.isArray(raw.logins) ? raw.logins : [],
    commands: Array.isArray(raw.commands) ? raw.commands : [],
    suspiciousFiles: Array.isArray(raw.suspiciousFiles) ? raw.suspiciousFiles : [],
    events: Array.isArray(raw.events) ? raw.events : [],
  };
}

function classifyParsedJson(parsed: unknown, filename: string): LoadedEvidence {
  // Array of host triage snapshots (fleet export)
  if (Array.isArray(parsed) && parsed.length > 0 && parsed[0]?.kind === 'host_triage') {
    return {
      kind: 'host_triage',
      snapshots: parsed.map((item, idx) => validateHostTriage(item, `${filename}_${idx}`)),
      filename,
    };
  }

  if (parsed && typeof parsed === 'object') {
    const obj = parsed as Record<string, any>;
    if (obj.kind === 'host_triage' || (Array.isArray(obj.processes) && Array.isArray(obj.connections))) {
      return {
        kind: 'host_triage',
        snapshots: [validateHostTriage(obj, filename)],
        filename,
      };
    }
    if (Array.isArray(obj.nodes) && Array.isArray(obj.edges)) {
      return {
        kind: 'ad',
        snapshot: validateAdSnapshot(obj),
        filename,
      };
    }
  }

  throw new Error(
    `无法识别文件格式 (${filename})。请上传 BloodDog AD 快照 (.json/.json.gz) 或主机取证包 (.zip/.json/.json.gz)。`,
  );
}

/**
 * Auto-detect and parse any uploaded evidence file (.zip, .json.gz, .json)
 * 100% locally in browser memory via fflate (zero network, works under file://).
 */
export async function parseAnyEvidenceFile(file: File): Promise<LoadedEvidence> {
  const bytes = new Uint8Array(await file.arrayBuffer());
  const lower = file.name.toLowerCase();

  // 1. ZIP archive (PK\x03\x04) — used by triage_linux.sh / triage_macos.sh / triage_windows.ps1
  const isZip =
    lower.endsWith('.zip') ||
    (bytes.length >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04);

  if (isZip) {
    const entries = unzipSync(bytes);
    const names = Object.keys(entries);
    // Look for triage.json first, then any .json / .json.gz inside archive
    const triageKey =
      names.find((n) => n.toLowerCase() === 'triage.json' || n.toLowerCase().endsWith('/triage.json')) ||
      names.find((n) => n.toLowerCase().endsWith('.json')) ||
      names.find((n) => n.toLowerCase().endsWith('.json.gz'));

    if (!triageKey) {
      throw new Error(`ZIP 压缩包 (${file.name}) 内未找到 triage.json 或有效的 JSON 快照文件。`);
    }

    let innerBytes = entries[triageKey];
    if (triageKey.toLowerCase().endsWith('.gz')) {
      innerBytes = gunzipSync(innerBytes);
    }
    const text = strFromU8(innerBytes).replace(/^\uFEFF/, '');
    const parsed = JSON.parse(text);
    return classifyParsedJson(parsed, file.name);
  }

  // 2. GZIP file (\x1f\x8b)
  const isGzip =
    lower.endsWith('.gz') ||
    (bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b);

  const text = (isGzip ? strFromU8(gunzipSync(bytes)) : strFromU8(bytes)).replace(/^\uFEFF/, '');

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error(`文件 (${file.name}) JSON 解析失败，请确认文件完整未损坏。`);
  }

  return classifyParsedJson(parsed, file.name);
}
