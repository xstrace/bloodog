import type { ADSnapshot } from '../types/snapshot';

async function gunzipBuffer(buffer: ArrayBuffer): Promise<string> {
  if (typeof DecompressionStream === 'undefined') {
    throw new Error('当前浏览器不支持原生 Gzip 解压，请上传未压缩的 .json 文件或升级浏览器。');
  }
  const stream = new Blob([buffer]).stream().pipeThrough(new DecompressionStream('gzip'));
  const response = new Response(stream);
  return response.text();
}

export function validateSnapshot(raw: unknown): ADSnapshot {
  if (!raw || typeof raw !== 'object') {
    throw new Error('文件内容不是有效的 JSON 对象。');
  }
  const obj = raw as Record<string, unknown>;
  if (!Array.isArray(obj.nodes) || !Array.isArray(obj.edges)) {
    throw new Error('缺少必需的 nodes 或 edges 数组，请确认文件由 BloodDog 采集器导出。');
  }
  if (!obj.metadata || typeof obj.metadata !== 'object') {
    throw new Error('缺少 metadata 元数据字段。');
  }

  const nodeIds = new Set<string>();
  const cleanNodes = obj.nodes
    .filter((n): n is Record<string, any> => Boolean(n && typeof n === 'object' && n.id && n.type))
    .map((n) => {
      const id = String(n.id);
      nodeIds.add(id);
      return {
        id,
        type: n.type,
        name: String(n.name || id),
        distinguishedName: String(n.distinguishedName || ''),
        sid: n.sid ? String(n.sid) : null,
        enabled: n.enabled !== false,
        tier0: Boolean(n.tier0),
        properties: n.properties && typeof n.properties === 'object' ? n.properties : {},
      };
    });

  const cleanEdges = obj.edges
    .filter(
      (e): e is Record<string, any> =>
        Boolean(
          e &&
            typeof e === 'object' &&
            e.source &&
            e.target &&
            e.type &&
            nodeIds.has(String(e.source)) &&
            nodeIds.has(String(e.target)),
        ),
    )
    .map((e, idx) => ({
      id: String(e.id || `e_${idx + 1}`),
      source: String(e.source),
      target: String(e.target),
      type: String(e.type),
      properties: e.properties && typeof e.properties === 'object' ? e.properties : {},
    }));

  const meta = obj.metadata as Record<string, any>;
  return {
    schemaVersion: String(obj.schemaVersion || '1.0'),
    metadata: {
      tool: String(meta.tool || 'BloodDog'),
      collectedAt: String(meta.collectedAt || new Date().toISOString()),
      durationSeconds: typeof meta.durationSeconds === 'number' ? meta.durationSeconds : undefined,
      domain: String(meta.domain || 'UNKNOWN.LOCAL'),
      domainSid: String(meta.domainSid || ''),
      baseDn: String(meta.baseDn || ''),
      dcHost: String(meta.dcHost || 'unknown'),
      readOnly: meta.readOnly !== false,
      collectionMode: String(meta.collectionMode || 'ldap'),
      warnings: Array.isArray(meta.warnings) ? meta.warnings.map(String) : [],
    },
    nodes: cleanNodes,
    edges: cleanEdges,
  };
}

export async function parseSnapshotFile(file: File): Promise<ADSnapshot> {
  const buffer = await file.arrayBuffer();
  const bytes = new Uint8Array(buffer);
  const isGzip =
    file.name.toLowerCase().endsWith('.gz') ||
    (bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b);

  const text = isGzip
    ? await gunzipBuffer(buffer)
    : new TextDecoder('utf-8').decode(bytes);

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error('JSON 解析失败，文件可能已损坏或不是合法的 JSON 快照。');
  }

  return validateSnapshot(parsed);
}
