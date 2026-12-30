import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  FileCode2,
  FileText,
  Info,
  KeyRound,
  Layers,
  Package,
  Search,
  Shield,
  Tag,
} from 'lucide-react';
import type { ArtifactAnalysisResult } from '../engine/artifactAnalyzer';
import { SeverityBadge } from './uiTheme';

interface FileBasicDetailsPanelProps {
  artifact: ArtifactAnalysisResult;
}

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

export function FileBasicDetailsPanel({ artifact }: FileBasicDetailsPanelProps) {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [impQuery, setImpQuery] = useState('');
  const [showManifestXml, setShowManifestXml] = useState(false);

  const copyVal = (key: string, value: string) => {
    navigator.clipboard?.writeText(value);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1400);
  };

  const bin = artifact.binary;
  const ext = bin?.extended;

  const filteredLibs = useMemo(() => {
    if (!bin) return [];
    const q = impQuery.trim().toLowerCase();
    if (!q) return bin.libraries;
    return bin.libraries
      .map((lib) => {
        if (lib.name.toLowerCase().includes(q)) return lib;
        const matched = lib.functions.filter((f) => f.toLowerCase().includes(q));
        return matched.length > 0 ? { ...lib, functions: matched } : null;
      })
      .filter((x): x is { name: string; functions: string[] } => x !== null);
  }, [bin, impQuery]);

  const basicPropRows: Array<{ label: string; value: string; mono?: boolean; copy?: boolean; alert?: boolean }> = [
    { label: '文件名 (File Name)', value: artifact.fileName, mono: true, copy: true },
    { label: '文件大小 (File Size)', value: `${formatBytes(artifact.size)} (${artifact.size.toLocaleString()} bytes)`, mono: true },
    { label: '识别类型 (File Type)', value: `${artifact.format} — ${artifact.formatDescription}` },
    { label: 'MIME 类型', value: artifact.mimeType, mono: true },
    { label: 'Magic 文件头', value: artifact.magicHex || '—', mono: true, copy: Boolean(artifact.magicHex) },
    ...(artifact.extensionMismatch
      ? [{ label: '扩展名校验', value: artifact.extensionMismatch, alert: true }]
      : []),
    ...(artifact.fileLastModified
      ? [{ label: '本地修改时间 (Last Modified)', value: artifact.fileLastModified, mono: true }]
      : []),
    { label: 'MD5', value: artifact.hashes.md5, mono: true, copy: !artifact.hashes.md5.startsWith('(') },
    { label: 'SHA-1', value: artifact.hashes.sha1, mono: true, copy: true },
    { label: 'SHA-256', value: artifact.hashes.sha256, mono: true, copy: true },
    { label: 'SHA-512', value: artifact.hashes.sha512, mono: true, copy: !artifact.hashes.sha512.startsWith('(') },
    ...(ext?.imphash ? [{ label: 'Imphash (PE 导入表指纹)', value: ext.imphash, mono: true, copy: true }] : []),
    ...(ext?.authentihash ? [{ label: 'Authentihash (PE 签名映像摘要)', value: ext.authentihash, mono: true, copy: true }] : []),
    ...(ext?.richHeaderHash ? [{ label: 'Rich Header MD5 (编译器指纹)', value: ext.richHeaderHash, mono: true, copy: true }] : []),
    ...(ext?.cdHash ? [{ label: 'CDHash (macOS CodeDirectory)', value: ext.cdHash, mono: true, copy: true }] : []),
    ...(bin?.buildId ? [{ label: bin.platform === 'macOS' ? 'Mach-O UUID' : 'GNU Build-ID', value: bin.buildId, mono: true, copy: true }] : []),
    {
      label: '信息熵与字节统计',
      value: `熵值 ${artifact.entropy}/8.00 · 可打印 ASCII ${artifact.byteStats.printableRatio}% · NULL ${artifact.byteStats.nullRatio}% · 高字节 ${artifact.byteStats.highByteRatio}% · 唯一字节 ${artifact.byteStats.uniqueBytes}/256`,
      mono: true,
    },
    ...(bin?.compilerHints.length
      ? [{ label: '编译器 / 加壳特征 (Toolchain)', value: bin.compilerHints.join(' · ') }]
      : []),
  ];

  return (
    <div className="space-y-5">
      {/* 1. VirusTotal-Style Basic Properties Table */}
      <div className="apple-card rounded-2xl overflow-hidden">
        <div
          className="px-5 py-3.5 flex items-center justify-between gap-2"
          style={{ backgroundColor: 'var(--bg-surface-alt)', borderBottom: '1px solid var(--border)' }}
        >
          <h3 className="text-[14.5px] font-semibold flex items-center gap-2" style={{ color: 'var(--text-primary)' }}>
            <Info className="w-4 h-4" style={{ color: 'var(--accent)' }} />
            基础属性与密码学指纹 (Basic Properties)
          </h3>
          <span className="text-[11.5px] font-mono" style={{ color: 'var(--text-tertiary)' }}>
            100% 本地离线计算
          </span>
        </div>
        <div className="divide-y divide-[var(--border-subtle)] text-[12.5px]">
          {basicPropRows.map((row) => (
            <div
              key={row.label}
              className="px-5 py-2.5 flex flex-col sm:flex-row sm:items-center gap-1 sm:gap-4"
              style={row.alert ? { backgroundColor: 'var(--red-soft)' } : undefined}
            >
              <div className="sm:w-60 shrink-0 font-medium text-[12px]" style={{ color: row.alert ? 'var(--red)' : 'var(--text-secondary)' }}>
                {row.label}
              </div>
              <div
                className={`flex-1 min-w-0 break-all ${row.mono ? 'font-mono text-[12px]' : ''}`}
                style={{ color: row.alert ? 'var(--red)' : 'var(--text-primary)', fontWeight: row.alert ? 600 : 400 }}
              >
                {row.value}
              </div>
              {row.copy && (
                <button
                  onClick={() => copyVal(row.label, row.value)}
                  className="self-start sm:self-center p-1 rounded hover:bg-[var(--bg-hover)] cursor-pointer shrink-0"
                  style={{ color: 'var(--text-tertiary)' }}
                  title="复制"
                >
                  {copiedKey === row.label ? (
                    <Check className="w-3.5 h-3.5" style={{ color: 'var(--green)' }} />
                  ) : (
                    <Copy className="w-3.5 h-3.5" />
                  )}
                </button>
              )}
            </div>
          ))}
        </div>
      </div>

      {/* 2. File Description / Version Info / Provenance Metadata */}
      <div className="apple-card rounded-2xl overflow-hidden">
        <div
          className="px-5 py-3.5 flex items-center justify-between gap-2"
          style={{ backgroundColor: 'var(--bg-surface-alt)', borderBottom: '1px solid var(--border)' }}
        >
          <h3 className="text-[14.5px] font-semibold flex items-center gap-2" style={{ color: 'var(--text-primary)' }}>
            <Tag className="w-4 h-4" style={{ color: 'var(--accent)' }} />
            文件描述、版本信息与来源元数据
            {bin?.platform === 'Windows' && ' (VS_VERSION_INFO)'}
            {bin?.platform === 'macOS' && ' (Info.plist / Build Info)'}
            {bin?.platform === 'Linux' && ' (ELF Notes / Toolchain)'}
          </h3>
          <span className="text-[11.5px]" style={{ color: 'var(--text-tertiary)' }}>
            {artifact.fileDescription.fields.length} 项属性
          </span>
        </div>

        {artifact.fileDescription.fields.length === 0 ? (
          <div className="p-5 text-[12.5px]" style={{ color: 'var(--text-tertiary)' }}>
            该文件未包含结构化版本资源或描述元信息。
          </div>
        ) : (
          <div className="p-5 grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3 text-[12.5px]">
            {artifact.fileDescription.fields.map((f) => (
              <div
                key={f.label}
                className="rounded-xl p-3 space-y-1"
                style={{
                  backgroundColor: f.alert ? 'var(--red-soft)' : 'var(--bg-surface-alt)',
                  border: `1px solid ${f.alert ? 'var(--red-border)' : 'var(--border)'}`,
                }}
              >
                <div className="flex items-center justify-between gap-1.5">
                  <span className="text-[11px]" style={{ color: f.alert ? 'var(--red)' : 'var(--text-tertiary)' }}>
                    {f.label}
                  </span>
                  {f.alert && (
                    <span className="px-1.5 py-0.2 rounded text-[10px] font-bold" style={{ backgroundColor: 'var(--red-solid)', color: '#fff' }}>
                      异常
                    </span>
                  )}
                </div>
                <div
                  className={`${f.mono ? 'font-mono text-[12px]' : ''} font-medium break-all`}
                  style={{ color: f.alert ? 'var(--red)' : 'var(--text-primary)' }}
                >
                  {f.value}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* 3. Binary Structure Details (PE / ELF / Mach-O) */}
      {bin && (
        <>
          {/* 3a. Headers, Extended Technical Specs & Mitigations */}
          <div className="apple-card rounded-2xl p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-[14.5px] font-semibold flex items-center gap-2" style={{ color: 'var(--text-primary)' }}>
                <Cpu className="w-4 h-4" style={{ color: 'var(--accent)' }} />
                二进制头结构与安全缓解机制 ({bin.platform} · {bin.formatLabel})
              </h3>
              {ext?.isDotNet && (
                <span
                  className="px-2.5 py-0.5 rounded-full text-[11px] font-semibold"
                  style={{ backgroundColor: 'var(--indigo-soft)', color: 'var(--indigo)' }}
                >
                  .NET CLR 托管程序
                </span>
              )}
            </div>

            {/* Technical Header Grid */}
            <div className="grid grid-cols-2 md:grid-cols-4 gap-2.5 text-[12px]">
              {[
                { k: '目标架构 (Arch)', v: bin.architecture },
                { k: '文件子类型 (SubType)', v: bin.subType },
                ...(bin.entryPoint
                  ? [{ k: '入口点 (EntryPoint)', v: `${bin.entryPoint}${ext?.entryPointSection ? ` (${ext.entryPointSection})` : ''}` }]
                  : []),
                ...(ext?.imageBase ? [{ k: '默认基址 (ImageBase)', v: ext.imageBase }] : []),
                ...(ext?.linkerVersion ? [{ k: '链接器版本 (Linker)', v: ext.linkerVersion }] : []),
                ...(ext?.osVersion ? [{ k: '目标 OS / 子系统版本', v: `${ext.osVersion} / ${ext.subsystemVersion || '—'}` }] : []),
                ...(ext?.sectionAlignment ? [{ k: '节/文件对齐', v: `${ext.sectionAlignment} / ${ext.fileAlignment || '—'}` }] : []),
                ...(ext?.headerChecksum || ext?.computedChecksum
                  ? [
                      {
                        k: 'PE 校验和 (CheckSum)',
                        v: `${ext.headerChecksum || '0x0'}${
                          ext.checksumValid === true
                            ? ' (匹配)'
                            : ext.checksumValid === false
                              ? ` (不匹配, 实际 ${ext.computedChecksum})`
                              : ext.computedChecksum
                                ? ` (计算值 ${ext.computedChecksum})`
                                : ''
                        }`,
                      },
                    ]
                  : []),
                ...(ext?.targetPlatform
                  ? [{ k: '目标平台 / MinOS / SDK', v: `${ext.targetPlatform} ${ext.minOs || ''} (SDK ${ext.sdkVersion || '—'})` }]
                  : []),
                ...(ext?.osAbi ? [{ k: 'ELF OS/ABI', v: ext.osAbi }] : []),
                ...(typeof ext?.importedSymCount === 'number'
                  ? [{ k: '动态符号 (导入 / 导出)', v: `${ext.importedSymCount} / ${ext.exportedSymCount || 0}` }]
                  : []),
              ].map((item) => (
                <div
                  key={item.k}
                  className="rounded-xl p-2.5 space-y-0.5"
                  style={{ backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }}
                >
                  <div className="text-[10.5px]" style={{ color: 'var(--text-tertiary)' }}>
                    {item.k}
                  </div>
                  <div className="font-mono font-semibold break-all" style={{ color: 'var(--text-primary)' }}>
                    {item.v}
                  </div>
                </div>
              ))}
            </div>

            {/* TLS Callbacks warning */}
            {ext?.tlsCallbacks && ext.tlsCallbacks.length > 0 && (
              <div
                className="rounded-xl px-3.5 py-2.5 text-[12px] font-mono flex items-center gap-2"
                style={{ backgroundColor: 'var(--red-soft)', color: 'var(--red)', border: '1px solid var(--red-border)' }}
              >
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>TLS Callbacks ({ext.tlsCallbacks.length}): {ext.tlsCallbacks.join(', ')}</span>
              </div>
            )}

            {/* RPATHs */}
            {(ext?.rpaths?.length || ext?.elfRpaths?.length) ? (
              <div className="text-[12px] font-mono p-2.5 rounded-xl" style={{ backgroundColor: 'var(--bg-code)' }}>
                <strong style={{ color: 'var(--text-secondary)' }}>RPATH / RUNPATH: </strong>
                {(ext.rpaths || ext.elfRpaths || []).join(' : ')}
              </div>
            ) : null}

            {/* Security Mitigations */}
            <div className="space-y-1.5 pt-1">
              <div className="text-[12px] font-semibold flex items-center gap-1.5" style={{ color: 'var(--text-secondary)' }}>
                <Shield className="w-3.5 h-3.5" style={{ color: 'var(--accent)' }} />
                编译期安全缓解特性
              </div>
              <div className="flex flex-wrap gap-2">
                {bin.mitigations.map((m) => (
                  <span
                    key={m.name}
                    className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-[12px] font-medium"
                    style={
                      m.enabled
                        ? { backgroundColor: 'var(--green-soft)', color: 'var(--green)' }
                        : { backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }
                    }
                  >
                    {m.enabled ? <CheckCircle2 className="w-3.5 h-3.5" /> : <AlertTriangle className="w-3.5 h-3.5" />}
                    {m.name}: {m.enabled ? '已开启' : '未开启'}
                  </span>
                ))}
              </div>
            </div>
          </div>

          {/* 3b. PE Rich Header & Resources / Manifest */}
          {(ext?.richHeader || ext?.resources?.length || ext?.manifest) && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
              {ext.richHeader && (
                <div className="apple-card rounded-2xl p-5 space-y-3">
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="text-[14px] font-semibold flex items-center gap-2" style={{ color: 'var(--text-primary)' }}>
                      <FileCode2 className="w-4 h-4" style={{ color: 'var(--purple)' }} />
                      PE Rich Header 编译器指纹
                    </h3>
                    <span className="font-mono text-[11px]" style={{ color: 'var(--text-tertiary)' }}>
                      Key {ext.richHeader.xorKey}
                    </span>
                  </div>
                  <div className="font-mono text-[11.5px] px-3 py-2 rounded-lg break-all" style={{ backgroundColor: 'var(--bg-code)' }}>
                    Rich MD5: <strong>{ext.richHeader.hashMd5}</strong>
                  </div>
                  <div className="space-y-1 text-[12px] font-mono">
                    {ext.richHeader.entries.map((e, i) => (
                      <div
                        key={i}
                        className="px-3 py-1.5 rounded-lg flex items-center justify-between gap-2"
                        style={{ backgroundColor: 'var(--bg-surface-alt)' }}
                      >
                        <span className="font-sans font-medium" style={{ color: 'var(--text-primary)' }}>
                          {e.toolName}
                        </span>
                        <span style={{ color: 'var(--text-secondary)' }}>
                          Build {e.build} · ×{e.count}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {(ext.resources?.length || ext.manifest) && (
                <div className="apple-card rounded-2xl p-5 space-y-3">
                  <h3 className="text-[14px] font-semibold flex items-center gap-2" style={{ color: 'var(--text-primary)' }}>
                    <Package className="w-4 h-4" style={{ color: 'var(--accent)' }} />
                    PE 资源目录 (.rsrc) 与 UAC 清单
                  </h3>
                  {ext.manifest && (
                    <div className="rounded-xl p-3 space-y-2 text-[12px]" style={{ backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }}>
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div>
                          <span style={{ color: 'var(--text-tertiary)' }}>UAC 执行级别: </span>
                          <strong
                            className="font-mono"
                            style={{
                              color:
                                ext.manifest.requestedExecutionLevel === 'requireAdministrator'
                                  ? 'var(--orange)'
                                  : 'var(--text-primary)',
                            }}
                          >
                            {ext.manifest.requestedExecutionLevel || '未指定'}
                          </strong>
                        </div>
                        <button
                          onClick={() => setShowManifestXml((v) => !v)}
                          className="text-[11.5px] font-medium cursor-pointer hover:underline"
                          style={{ color: 'var(--accent)' }}
                        >
                          {showManifestXml ? '收起 Manifest XML' : '查看 Manifest XML'}
                        </button>
                      </div>
                      {ext.manifest.assemblyName && (
                        <div className="font-mono text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                          Assembly: {ext.manifest.assemblyName} {ext.manifest.assemblyVersion || ''}
                        </div>
                      )}
                      {showManifestXml && (
                        <pre className="p-2.5 rounded-lg font-mono text-[10.5px] overflow-x-auto max-h-48" style={{ backgroundColor: 'var(--bg-code)' }}>
                          {ext.manifest.rawXml}
                        </pre>
                      )}
                    </div>
                  )}
                  {ext.resources && ext.resources.length > 0 && (
                    <div className="rounded-xl overflow-hidden" style={{ border: '1px solid var(--border)' }}>
                      <table className="w-full text-[12px] text-left font-mono">
                        <thead style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }}>
                          <tr>
                            <th className="py-1.5 px-3">资源类型</th>
                            <th className="py-1.5 px-2 text-right">数量</th>
                            <th className="py-1.5 px-2 text-right">总大小</th>
                            <th className="py-1.5 px-3 text-right">最高熵</th>
                          </tr>
                        </thead>
                        <tbody>
                          {ext.resources.map((r) => (
                            <tr key={`${r.typeId}_${r.typeName}`} style={{ borderTop: '1px solid var(--border-subtle)' }}>
                              <td className="py-1.5 px-3 font-semibold">{r.typeName}</td>
                              <td className="py-1.5 px-2 text-right">{r.count}</td>
                              <td className="py-1.5 px-2 text-right">{formatBytes(r.totalSize)}</td>
                              <td
                                className="py-1.5 px-3 text-right"
                                style={{ color: r.maxEntropy >= 7.1 ? 'var(--red)' : 'var(--text-secondary)' }}
                              >
                                {r.maxEntropy.toFixed(2)}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}

          {/* 3c. Sections / Segments Table with inline visual entropy bar */}
          <div className="apple-card rounded-2xl overflow-hidden">
            <div
              className="px-5 py-3 text-[14px] font-semibold flex items-center gap-2"
              style={{ backgroundColor: 'var(--bg-surface-alt)', borderBottom: '1px solid var(--border)' }}
            >
              <Layers className="w-4 h-4" style={{ color: 'var(--accent)' }} />
              节区 / 段表结构 ({bin.sections.length})
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-[12.5px] text-left">
                <thead style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)', borderBottom: '1px solid var(--border)' }}>
                  <tr>
                    <th className="py-2 px-4">名称</th>
                    <th className="py-2 px-3">虚拟地址 (VA)</th>
                    <th className="py-2 px-3">原始大小 / 虚拟大小</th>
                    <th className="py-2 px-3">权限</th>
                    <th className="py-2 px-3 w-44">信息熵 (Entropy)</th>
                    <th className="py-2 px-4">特征标记</th>
                  </tr>
                </thead>
                <tbody className="font-mono">
                  {bin.sections.map((s, idx) => (
                    <tr key={`${s.name}_${idx}`} style={{ borderBottom: '1px solid var(--border-subtle)' }}>
                      <td className="py-2 px-4 font-semibold">{s.name}</td>
                      <td className="py-2 px-3" style={{ color: 'var(--text-secondary)' }}>{s.virtualAddr}</td>
                      <td className="py-2 px-3" style={{ color: 'var(--text-secondary)' }}>
                        {formatBytes(s.rawSize)} / {formatBytes(s.virtualSize)}
                      </td>
                      <td className="py-2 px-3">
                        <span
                          className="px-2 py-0.5 rounded-full text-[11px] font-bold"
                          style={
                            s.permissions.includes('W') && s.permissions.includes('X')
                              ? { backgroundColor: 'var(--red-soft)', color: 'var(--red)' }
                              : { backgroundColor: 'var(--bg-subtle)' }
                          }
                        >
                          {s.permissions}
                        </span>
                      </td>
                      <td className="py-2 px-3">
                        <div className="flex items-center gap-2">
                          <div className="flex-1 h-1.5 rounded-full overflow-hidden" style={{ backgroundColor: 'var(--bg-subtle)' }}>
                            <div
                              className="h-full rounded-full"
                              style={{
                                width: `${Math.min(100, Math.round((s.entropy / 8) * 100))}%`,
                                backgroundColor:
                                  s.entropy >= 7.1
                                    ? 'var(--red-solid)'
                                    : s.entropy >= 6.2
                                      ? 'var(--orange-solid)'
                                      : 'var(--accent)',
                              }}
                            />
                          </div>
                          <span style={{ color: s.entropy >= 7.1 ? 'var(--red)' : 'var(--text-secondary)' }}>
                            {s.entropy.toFixed(2)}
                          </span>
                        </div>
                      </td>
                      <td className="py-2 px-4 font-sans text-[12px]">
                        {s.flags.length ? (
                          <span style={{ color: 'var(--red)' }}>{s.flags.join(' · ')}</span>
                        ) : (
                          <span style={{ color: 'var(--text-tertiary)' }}>正常</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* 3d. macOS Entitlements */}
          {bin.signature.entitlementsXml && (
            <div className="apple-card rounded-2xl p-5 space-y-2.5">
              <h3 className="text-[14.5px] font-semibold flex items-center gap-2">
                <KeyRound className="w-4 h-4" style={{ color: 'var(--purple)' }} />
                macOS Entitlements 权限清单 (LC_CODE_SIGNATURE)
              </h3>
              {bin.signature.riskyEntitlements && bin.signature.riskyEntitlements.length > 0 && (
                <div className="flex flex-wrap gap-1.5">
                  {bin.signature.riskyEntitlements.map((re) => (
                    <span key={re} className="px-2.5 py-0.5 rounded-full text-[11px] font-semibold" style={{ backgroundColor: 'var(--red-soft)', color: 'var(--red)' }}>
                      ⚠ {re}
                    </span>
                  ))}
                </div>
              )}
              <pre className="p-3.5 rounded-xl font-mono text-[11.5px] overflow-x-auto" style={{ backgroundColor: 'var(--bg-code)' }}>
                {bin.signature.entitlementsXml}
              </pre>
            </div>
          )}

          {/* 3e. Searchable Imports, Exports & Suspicious APIs */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            <div className="apple-card rounded-2xl p-5 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-[14.5px] font-semibold">
                  依赖库与导入表 ({bin.libraries.length} 个库)
                </h3>
                <div className="relative w-48">
                  <Search className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2" style={{ color: 'var(--text-tertiary)' }} />
                  <input
                    type="text"
                    value={impQuery}
                    onChange={(e) => setImpQuery(e.target.value)}
                    placeholder="过滤 DLL / API..."
                    className="apple-input w-full pl-8 pr-2.5 py-1 text-[11.5px]"
                  />
                </div>
              </div>
              <div className="space-y-2 max-h-80 overflow-y-auto">
                {filteredLibs.length === 0 ? (
                  <div className="text-[12px]" style={{ color: 'var(--text-tertiary)' }}>
                    无匹配导入项。
                  </div>
                ) : (
                  filteredLibs.map((lib, idx) => (
                    <div key={idx} className="p-2.5 rounded-xl" style={{ backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }}>
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-[12px] font-semibold break-all" style={{ color: 'var(--accent)' }}>
                          {lib.name}
                        </span>
                        {lib.functions.length > 0 && (
                          <span className="font-mono text-[10.5px] shrink-0" style={{ color: 'var(--text-tertiary)' }}>
                            {lib.functions.length} API
                          </span>
                        )}
                      </div>
                      {lib.functions.length > 0 && (
                        <div className="flex flex-wrap gap-1 mt-1.5">
                          {lib.functions.slice(0, 40).map((fn) => (
                            <span key={fn} className="px-1.5 py-0.5 rounded font-mono text-[10.5px]" style={{ backgroundColor: 'var(--bg-code)' }}>
                              {fn}
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                  ))
                )}
              </div>
            </div>

            <div className="apple-card rounded-2xl p-5 space-y-3">
              <h3 className="text-[14.5px] font-semibold">
                高危 API 命中 ({bin.suspiciousApis.length})
                {bin.exports.length > 0 && ` · 导出函数 (${bin.exports.length})`}
              </h3>
              <div className="space-y-2 max-h-80 overflow-y-auto">
                {bin.suspiciousApis.length === 0 ? (
                  <div className="text-[12px]" style={{ color: 'var(--text-tertiary)' }}>
                    未命中高危注入/凭证/反调试导入 API 规则。
                  </div>
                ) : (
                  bin.suspiciousApis.map((hit, idx) => (
                    <div key={idx} className="p-2.5 rounded-xl flex items-center justify-between gap-2 text-[12px]" style={{ backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }}>
                      <div className="min-w-0">
                        <div className="font-mono font-semibold break-all" style={{ color: 'var(--red)' }}>
                          {hit.library}!{hit.api}
                        </div>
                        <div className="text-[11px]" style={{ color: 'var(--text-secondary)' }}>
                          {hit.category}
                        </div>
                      </div>
                      <SeverityBadge severity={hit.severity} />
                    </div>
                  ))
                )}
                {bin.exports.length > 0 && (
                  <div className="pt-2 space-y-1.5" style={{ borderTop: '1px solid var(--border-subtle)' }}>
                    <div className="text-[12px] font-semibold flex items-center gap-1.5" style={{ color: 'var(--text-secondary)' }}>
                      <FileText className="w-3.5 h-3.5" />
                      导出函数表 (Exports · 前 40 项)
                    </div>
                    <div className="flex flex-wrap gap-1">
                      {bin.exports.slice(0, 40).map((fn) => (
                        <span key={fn} className="px-1.5 py-0.5 rounded font-mono text-[10.5px]" style={{ backgroundColor: 'var(--bg-code)' }}>
                          {fn}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
