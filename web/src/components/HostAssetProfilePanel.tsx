import React, { useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Check,
  Copy,
  Cpu,
  Globe,
  HardDrive,
  Info,
  Network,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Wifi,
} from 'lucide-react';
import type { HostSecurityControl, HostTriageSnapshot } from '../types/triage';

interface HostAssetProfilePanelProps {
  host: HostTriageSnapshot;
  compact?: boolean;
  onOpenFullProfile?: () => void;
  onOpenCollectorGuide?: () => void;
  onHuntIoc?: (ioc: string) => void;
}

const OS_BADGE: Record<string, { label: string; bg: string; fg: string }> = {
  linux: { label: 'Linux', bg: 'var(--green-soft)', fg: 'var(--green)' },
  windows: { label: 'Windows', bg: 'var(--accent-soft)', fg: 'var(--accent)' },
  macos: { label: 'macOS', bg: 'var(--purple-soft)', fg: 'var(--purple)' },
};

function formatMbToGb(mb?: number): string {
  if (!mb || mb <= 0) return '—';
  if (mb < 1024) return `${mb} MB`;
  return `${(mb / 1024).toFixed(1)} GB`;
}

function formatIso(iso?: string): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

function secStyle(status: HostSecurityControl['status']) {
  if (status === 'enabled') return { bg: 'var(--green-soft)', fg: 'var(--green)', label: '正常 / 已启用', Icon: ShieldCheck };
  if (status === 'disabled') return { bg: 'var(--red-soft)', fg: 'var(--red)', label: '已关闭 / 高危', Icon: ShieldAlert };
  if (status === 'warning') return { bg: 'var(--orange-soft)', fg: 'var(--orange)', label: '需关注', Icon: AlertTriangle };
  return { bg: 'var(--bg-subtle)', fg: 'var(--text-secondary)', label: '未知', Icon: Shield };
}

export function HostAssetProfilePanel({
  host,
  compact = false,
  onOpenFullProfile,
  onOpenCollectorGuide,
  onHuntIoc,
}: HostAssetProfilePanelProps) {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [showAllIfaces, setShowAllIfaces] = useState(false);

  const m = host.metadata;
  const hw = host.hardware;
  const nc = host.networkConfig;
  const disks = host.disks || [];
  const secControls = host.securityControls || [];
  const osMeta = OS_BADGE[m.os] || OS_BADGE.linux;

  const copyVal = (key: string, val: string) => {
    if (!val || val === '—') return;
    navigator.clipboard?.writeText(val);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1400);
  };

  const primaryIface = useMemoPrimaryIface(host);
  const memPct =
    hw && hw.memoryTotalMb > 0 && hw.memoryUsedMb !== undefined
      ? Math.min(100, Math.round((hw.memoryUsedMb / hw.memoryTotalMb) * 100))
      : null;

  const allIfaces = nc?.interfaces || [];
  const visibleIfaces = showAllIfaces
    ? allIfaces
    : allIfaces.filter((i) => {
        const isLo = i.name === 'lo' || i.name === 'lo0' || i.type === 'Loopback';
        const isInactiveNoIp = i.status !== 'UP' && i.ipv4.length === 0 && i.ipv6.length === 0;
        return !isLo && !isInactiveNoIp;
      });
  const hiddenIfaceCount = allIfaces.length - visibleIfaces.length;

  const isLegacyBundle = !hw?.cpuModel && allIfaces.length === 0 && disks.length === 0;

  if (compact) {
    return (
      <div className="apple-card rounded-2xl p-5 space-y-4">
        {/* Top Identity Bar */}
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="space-y-1 min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <span
                className="px-2 py-0.5 rounded-full text-[11px] font-semibold"
                style={{ backgroundColor: osMeta.bg, color: osMeta.fg }}
              >
                {osMeta.label}
              </span>
              <h2
                className="text-[19px] font-bold tracking-tight flex items-center gap-2"
                style={{ color: 'var(--text-primary)' }}
              >
                <Server className="w-4 h-4" style={{ color: 'var(--accent)' }} />
                {m.hostname}
              </h2>
              {m.fqdn && m.fqdn !== m.hostname && (
                <span className="font-mono text-[12px]" style={{ color: 'var(--text-secondary)' }}>
                  ({m.fqdn})
                </span>
              )}
              {m.domain && (
                <span
                  className="px-2 py-0.5 rounded-full text-[11px] font-mono font-medium"
                  style={{ backgroundColor: 'var(--indigo-soft)', color: 'var(--indigo)' }}
                >
                  域: {m.domain}
                </span>
              )}
              {hw?.virtualization && (
                <span
                  className="px-2 py-0.5 rounded-full text-[11px] font-medium"
                  style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }}
                >
                  {hw.virtualization}
                </span>
              )}
              <span
                className="px-2 py-0.5 rounded-full text-[11px] font-semibold"
                style={
                  m.isElevated
                    ? { backgroundColor: 'var(--green-soft)', color: 'var(--green)' }
                    : { backgroundColor: 'var(--orange-soft)', color: 'var(--orange)' }
                }
              >
                {m.isElevated ? `特权采集 (${m.currentUser || 'root/Admin'})` : `普通用户 (${m.currentUser || 'user'})`}
              </span>
            </div>
            <div className="text-[12.5px] flex flex-wrap items-center gap-x-3 gap-y-1" style={{ color: 'var(--text-secondary)' }}>
              <span>{m.osVersion}</span>
              {m.kernel && <span className="font-mono">内核 {m.kernel}</span>}
              {(m.arch || hw?.arch) && <span className="font-mono">{m.arch || hw?.arch}</span>}
              {m.uptime && <span>运行 {m.uptime}</span>}
              <span className="font-mono text-[11.5px]" style={{ color: 'var(--text-tertiary)' }}>
                采集于 {formatIso(m.collectedAt)} ({m.timezone})
              </span>
            </div>
          </div>

          {onOpenFullProfile && (
            <button
              onClick={onOpenFullProfile}
              className="apple-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px] shrink-0"
            >
              硬件 / 网卡 / 基线详情
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          )}
        </div>

        {/* 4-Column Quick Asset Grid */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          <div
            className="rounded-xl p-3 space-y-1"
            style={{ backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }}
          >
            <div className="text-[11px] font-medium flex items-center gap-1.5" style={{ color: 'var(--text-tertiary)' }}>
              <Cpu className="w-3.5 h-3.5" />
              硬件与算力
            </div>
            <div className="text-[12.5px] font-semibold truncate" style={{ color: 'var(--text-primary)' }} title={hw?.cpuModel || ''}>
              {hw?.cpuModel || (m.arch || hw?.arch ? `${m.arch || hw?.arch} 处理器` : '未采集 (需 v2.0 脚本)')}
            </div>
            <div className="text-[11.5px] font-mono" style={{ color: 'var(--text-secondary)' }}>
              {hw?.cpuCores ? `${hw.cpuCores} 核` : '—'} · 内存{' '}
              {hw?.memoryTotalMb
                ? `${hw.memoryUsedMb ? `${formatMbToGb(hw.memoryUsedMb)} / ` : ''}${formatMbToGb(hw.memoryTotalMb)}`
                : '—'}
            </div>
          </div>

          <div
            className="rounded-xl p-3 space-y-1"
            style={{ backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }}
          >
            <div className="text-[11px] font-medium flex items-center gap-1.5" style={{ color: 'var(--text-tertiary)' }}>
              <Network className="w-3.5 h-3.5" />
              主网卡与 IP / MAC
            </div>
            <div className="text-[12.5px] font-mono font-semibold truncate" style={{ color: 'var(--text-primary)' }}>
              {primaryIface.ip || m.ips[0] || '—'}
              {primaryIface.name ? ` (${primaryIface.name})` : ''}
            </div>
            <div className="text-[11.5px] font-mono truncate" style={{ color: 'var(--text-secondary)' }}>
              {primaryIface.mac ? `MAC ${primaryIface.mac}` : `共 ${m.ips.length} 个 IPv4`}
              {allIfaces.length > 0 ? ` · ${allIfaces.length} 网卡` : ''}
            </div>
          </div>

          <div
            className="rounded-xl p-3 space-y-1"
            style={{ backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }}
          >
            <div className="text-[11px] font-medium flex items-center gap-1.5" style={{ color: 'var(--text-tertiary)' }}>
              <Globe className="w-3.5 h-3.5" />
              网关与 DNS 解析
            </div>
            <div className="text-[12.5px] font-mono font-semibold truncate" style={{ color: 'var(--text-primary)' }}>
              GW: {nc?.defaultGateway || '—'}
            </div>
            <div className="text-[11.5px] font-mono truncate" style={{ color: 'var(--text-secondary)' }}>
              DNS: {nc?.dnsServers?.length ? nc.dnsServers.slice(0, 2).join(', ') : '—'}
            </div>
          </div>

          <div
            className="rounded-xl p-3 space-y-1"
            style={{ backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }}
          >
            <div className="text-[11px] font-medium flex items-center gap-1.5" style={{ color: 'var(--text-tertiary)' }}>
              <HardDrive className="w-3.5 h-3.5" />
              型号与磁盘概览
            </div>
            <div className="text-[12.5px] font-semibold truncate" style={{ color: 'var(--text-primary)' }}>
              {[hw?.manufacturer, hw?.model].filter(Boolean).join(' ') || '设备型号未采集'}
            </div>
            <div className="text-[11.5px] font-mono truncate" style={{ color: 'var(--text-secondary)' }}>
              {disks.length > 0
                ? `${disks[0].mountPoint} ${disks[0].usedGb}/${disks[0].totalGb} GB (${disks[0].usedPercent}%)`
                : hw?.serialNumber
                  ? `SN: ${hw.serialNumber}`
                  : '磁盘未采集'}
            </div>
          </div>
        </div>

        {/* Security Posture Quick Pills */}
        {secControls.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
            <span className="text-[11.5px] font-semibold mr-1" style={{ color: 'var(--text-secondary)' }}>
              安全基线:
            </span>
            {secControls.map((sc) => {
              const st = secStyle(sc.status);
              const Icon = st.Icon;
              return (
                <span
                  key={sc.name}
                  className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[11px] font-medium"
                  style={{ backgroundColor: st.bg, color: st.fg }}
                  title={sc.detail}
                >
                  <Icon className="w-3 h-3" />
                  {sc.name}: {sc.status === 'enabled' ? '开启' : sc.status === 'disabled' ? '关闭' : sc.status === 'warning' ? '告警' : '未知'}
                </span>
              );
            })}
          </div>
        )}

        {/* Warnings */}
        {m.warnings.length > 0 && (
          <div
            className="rounded-xl px-3.5 py-2.5 text-[12px] flex items-start gap-2"
            style={{ backgroundColor: 'var(--amber-soft)', color: 'var(--amber)' }}
          >
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
            <div className="space-y-0.5">
              {m.warnings.map((w, idx) => (
                <div key={idx}>{w}</div>
              ))}
            </div>
          </div>
        )}
      </div>
    );
  }

  // FULL DEEP ASSET PROFILE VIEW (System / Hardware / NICs / Gateway / DNS / Hosts / ARP / Disks / Security Posture)
  return (
    <div className="space-y-5">
      {isLegacyBundle && (
        <div
          className="rounded-2xl px-4 py-3 text-[12.5px] flex flex-wrap items-center justify-between gap-3"
          style={{
            backgroundColor: 'var(--accent-soft)',
            color: 'var(--accent)',
            border: '1px solid var(--accent-border)',
          }}
        >
          <div className="flex items-center gap-2">
            <Info className="w-4 h-4 shrink-0" />
            <span>
              当前快照为旧版 v1.0 采集包，部分硬件型号、全量网卡 MAC、磁盘分区与安全基线字段未采集。使用新版 v2.0 采集脚本重新采集即可自动呈现完整主机画像。
            </span>
          </div>
          {onOpenCollectorGuide && (
            <button onClick={onOpenCollectorGuide} className="apple-btn-primary px-3 py-1 text-[11.5px] shrink-0">
              获取 v2.0 采集脚本
            </button>
          )}
        </div>
      )}

      {/* Card 1: Host Identity & Hardware Specifications */}
      <div className="apple-card rounded-2xl p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 flex-wrap">
            <span
              className="px-2.5 py-0.5 rounded-full text-[11.5px] font-semibold"
              style={{ backgroundColor: osMeta.bg, color: osMeta.fg }}
            >
              {osMeta.label}
            </span>
            <h3 className="text-[17px] font-bold tracking-tight" style={{ color: 'var(--text-primary)' }}>
              {m.hostname} — 主机身份与硬件规格
            </h3>
            {hw?.virtualization && (
              <span
                className="px-2.5 py-0.5 rounded-full text-[11px] font-medium"
                style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }}
              >
                {hw.virtualization}
              </span>
            )}
          </div>
          <span
            className="px-2.5 py-1 rounded-full text-[11.5px] font-semibold"
            style={
              m.isElevated
                ? { backgroundColor: 'var(--green-soft)', color: 'var(--green)' }
                : { backgroundColor: 'var(--orange-soft)', color: 'var(--orange)' }
            }
          >
            采集权限：{m.isElevated ? 'root / 管理员' : '普通用户（受限）'}
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3 text-[12.5px]">
          {[
            { k: '主机名 (Hostname)', v: m.hostname, mono: true, copy: true },
            { k: '完全限定域名 (FQDN)', v: m.fqdn || m.hostname, mono: true, copy: true },
            { k: '所属域 / 工作组 (Domain)', v: m.domain || '无 (独立主机)', mono: true },
            { k: '操作系统版本 (OS)', v: m.osVersion },
            { k: '内核版本 / 架构', v: [m.kernel, m.arch || hw?.arch].filter(Boolean).join(' · ') || '—', mono: true },
            { k: 'CPU 处理器与核心数', v: hw?.cpuModel ? `${hw.cpuModel}${hw.cpuCores ? ` (${hw.cpuCores} 核)` : ''}` : hw?.cpuCores ? `${hw.cpuCores} 核` : '—' },
            {
              k: '物理内存 (RAM)',
              v: hw?.memoryTotalMb
                ? `${hw.memoryUsedMb ? `已用 ${formatMbToGb(hw.memoryUsedMb)} / ` : ''}总计 ${formatMbToGb(hw.memoryTotalMb)}${memPct !== null ? ` (${memPct}%)` : ''}`
                : '—',
              barPct: memPct,
            },
            { k: '设备厂商与型号', v: [hw?.manufacturer, hw?.model].filter(Boolean).join(' · ') || '—' },
            { k: '硬件序列号 (Serial)', v: hw?.serialNumber || '—', mono: true, copy: Boolean(hw?.serialNumber) },
            { k: '系统 / 主板 UUID', v: hw?.uuid || '—', mono: true, copy: Boolean(hw?.uuid) },
            { k: '开机时间 / 运行时长', v: [m.bootTime ? formatIso(m.bootTime) : '', m.uptime].filter(Boolean).join(' · ') || '—', mono: true },
            { k: '采集时间 / 时区 / 账号', v: `${formatIso(m.collectedAt)} · ${m.timezone} · ${m.currentUser || '—'}` },
          ].map((item) => (
            <div
              key={item.k}
              className="rounded-xl p-3 space-y-1"
              style={{ backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px]" style={{ color: 'var(--text-tertiary)' }}>
                  {item.k}
                </span>
                {item.copy && item.v && item.v !== '—' && (
                  <button
                    onClick={() => copyVal(item.k, item.v)}
                    className="p-0.5 rounded hover:bg-[var(--bg-hover)] cursor-pointer"
                    style={{ color: 'var(--text-tertiary)' }}
                    title="复制"
                  >
                    {copiedKey === item.k ? (
                      <Check className="w-3 h-3" style={{ color: 'var(--green)' }} />
                    ) : (
                      <Copy className="w-3 h-3" />
                    )}
                  </button>
                )}
              </div>
              <div
                className={`${item.mono ? 'font-mono' : ''} font-medium break-all leading-snug`}
                style={{ color: 'var(--text-primary)' }}
              >
                {item.v}
              </div>
              {typeof item.barPct === 'number' && (
                <div className="h-1.5 rounded-full overflow-hidden mt-1.5" style={{ backgroundColor: 'var(--bg-subtle)' }}>
                  <div
                    className="h-full rounded-full"
                    style={{
                      width: `${item.barPct}%`,
                      backgroundColor: item.barPct >= 85 ? 'var(--red-solid)' : item.barPct >= 70 ? 'var(--orange-solid)' : 'var(--accent)',
                    }}
                  />
                </div>
              )}
            </div>
          ))}
        </div>

        {m.warnings.length > 0 && (
          <div
            className="rounded-xl p-3 text-[12px] space-y-1"
            style={{ backgroundColor: 'var(--amber-soft)', color: 'var(--amber)' }}
          >
            <div className="font-semibold flex items-center gap-1.5">
              <AlertTriangle className="w-3.5 h-3.5" />
              采集完整性提示 ({m.warnings.length})
            </div>
            {m.warnings.map((w, i) => (
              <div key={i}>• {w}</div>
            ))}
          </div>
        )}
      </div>

      {/* Card 2: Security Posture Baseline */}
      {secControls.length > 0 && (
        <div className="apple-card rounded-2xl p-6 space-y-3.5">
          <h3 className="text-[15.5px] font-semibold flex items-center gap-2" style={{ color: 'var(--text-primary)' }}>
            <ShieldCheck className="w-4 h-4" style={{ color: 'var(--accent)' }} />
            终端安全防护基线体检 ({secControls.length} 项)
          </h3>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
            {secControls.map((sc) => {
              const st = secStyle(sc.status);
              const Icon = st.Icon;
              return (
                <div
                  key={sc.name}
                  className="rounded-xl p-3.5 space-y-1.5"
                  style={{
                    backgroundColor: sc.status === 'disabled' ? 'var(--red-soft)' : 'var(--bg-surface-alt)',
                    border: `1px solid ${sc.status === 'disabled' ? 'var(--red-border)' : 'var(--border)'}`,
                  }}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[13px] font-semibold flex items-center gap-1.5" style={{ color: 'var(--text-primary)' }}>
                      <Icon className="w-4 h-4 shrink-0" style={{ color: st.fg }} />
                      {sc.name}
                    </span>
                    <span
                      className="px-2 py-0.5 rounded-full text-[10.5px] font-semibold shrink-0"
                      style={{ backgroundColor: st.bg, color: st.fg }}
                    >
                      {st.label}
                    </span>
                  </div>
                  <div className="text-[11.5px] font-mono break-all" style={{ color: 'var(--text-secondary)' }}>
                    {sc.detail || '—'}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Card 3: Network Interfaces, Gateway, DNS, Hosts & ARP */}
      <div className="apple-card rounded-2xl p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-0.5">
            <h3 className="text-[15.5px] font-semibold flex items-center gap-2" style={{ color: 'var(--text-primary)' }}>
              <Wifi className="w-4 h-4" style={{ color: 'var(--accent)' }} />
              网卡接口与网络配置 ({allIfaces.length > 0 ? `${allIfaces.length} 块网卡` : `${m.ips.length} 个 IP`})
            </h3>
            <div className="flex flex-wrap items-center gap-3 text-[12px] font-mono" style={{ color: 'var(--text-secondary)' }}>
              <span>默认网关: <strong style={{ color: 'var(--text-primary)' }}>{nc?.defaultGateway || '—'}</strong></span>
              <span>
                DNS 服务器:{' '}
                <strong style={{ color: 'var(--text-primary)' }}>
                  {nc?.dnsServers?.length ? nc.dnsServers.join(', ') : '—'}
                </strong>
              </span>
            </div>
          </div>

          {hiddenIfaceCount > 0 && (
            <label
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-[11.5px] font-medium cursor-pointer select-none"
              style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }}
            >
              <input
                type="checkbox"
                checked={showAllIfaces}
                onChange={(e) => setShowAllIfaces(e.target.checked)}
                className="accent-[var(--accent)] cursor-pointer"
              />
              显示回环/未激活虚拟网卡 (+{hiddenIfaceCount})
            </label>
          )}
        </div>

        {visibleIfaces.length > 0 ? (
          <div className="rounded-xl overflow-hidden overflow-x-auto" style={{ border: '1px solid var(--border)' }}>
            <table className="w-full text-[12.5px] text-left">
              <thead style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)', borderBottom: '1px solid var(--border)' }}>
                <tr>
                  <th className="py-2.5 px-4">网卡名称</th>
                  <th className="py-2.5 px-3">状态</th>
                  <th className="py-2.5 px-3">类型 / 描述</th>
                  <th className="py-2.5 px-3">MAC 地址</th>
                  <th className="py-2.5 px-3">IPv4 地址</th>
                  <th className="py-2.5 px-3">IPv6 地址</th>
                  <th className="py-2.5 px-3 text-right">MTU</th>
                </tr>
              </thead>
              <tbody className="font-mono">
                {visibleIfaces.map((nic, idx) => (
                  <tr key={`${nic.name}_${idx}`} style={{ borderBottom: '1px solid var(--border-subtle)' }}>
                    <td className="py-2.5 px-4 font-semibold" style={{ color: 'var(--text-primary)' }}>
                      {nic.name}
                    </td>
                    <td className="py-2.5 px-3">
                      <span
                        className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10.5px] font-sans font-semibold"
                        style={
                          nic.status === 'UP'
                            ? { backgroundColor: 'var(--green-soft)', color: 'var(--green)' }
                            : { backgroundColor: 'var(--bg-subtle)', color: 'var(--text-tertiary)' }
                        }
                      >
                        <span className="w-1.5 h-1.5 rounded-full" style={{ backgroundColor: nic.status === 'UP' ? 'var(--green)' : 'var(--text-tertiary)' }} />
                        {nic.status}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 font-sans text-[12px]" style={{ color: 'var(--text-secondary)' }}>
                      {nic.type || 'Interface'}
                    </td>
                    <td className="py-2.5 px-3">
                      {nic.mac ? (
                        <button
                          onClick={() => copyVal(`mac_${nic.name}`, nic.mac)}
                          className="hover:underline cursor-pointer"
                          style={{ color: 'var(--text-primary)' }}
                          title="点击复制 MAC"
                        >
                          {copiedKey === `mac_${nic.name}` ? '已复制!' : nic.mac}
                        </button>
                      ) : (
                        <span style={{ color: 'var(--text-tertiary)' }}>—</span>
                      )}
                    </td>
                    <td className="py-2.5 px-3">
                      {nic.ipv4.length > 0 ? (
                        <div className="flex flex-wrap gap-1">
                          {nic.ipv4.map((ip) => (
                            <button
                              key={ip}
                              onClick={() => onHuntIoc?.(ip.split('/')[0])}
                              className="px-2 py-0.5 rounded-full text-[11px] font-semibold cursor-pointer"
                              style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }}
                              title="点击跨全库反查该 IP"
                            >
                              {ip}
                            </button>
                          ))}
                        </div>
                      ) : (
                        <span style={{ color: 'var(--text-tertiary)' }}>—</span>
                      )}
                    </td>
                    <td className="py-2.5 px-3 text-[11px] max-w-[240px] truncate" style={{ color: 'var(--text-secondary)' }} title={nic.ipv6.join(', ')}>
                      {nic.ipv6.length > 0 ? nic.ipv6[0] : '—'}
                    </td>
                    <td className="py-2.5 px-3 text-right" style={{ color: 'var(--text-secondary)' }}>
                      {nic.mtu || '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="flex flex-wrap gap-2">
            {m.ips.length > 0 ? (
              m.ips.map((ip) => (
                <button
                  key={ip}
                  onClick={() => onHuntIoc?.(ip)}
                  className="px-3 py-1 rounded-full font-mono text-[12px] font-semibold cursor-pointer"
                  style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }}
                >
                  {ip}
                </button>
              ))
            ) : (
              <span className="text-[12.5px]" style={{ color: 'var(--text-tertiary)' }}>
                未采集到活跃网卡接口。
              </span>
            )}
          </div>
        )}

        {/* Hosts Entries & ARP Neighbors side-by-side */}
        {((nc?.hostsEntries?.length || 0) > 0 || (nc?.arpNeighbors?.length || 0) > 0) && (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 pt-1">
            <div className="rounded-xl p-4 space-y-2" style={{ backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }}>
              <div className="text-[13px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                Hosts 自定义解析条目 ({nc?.hostsEntries?.length || 0})
              </div>
              {nc?.hostsEntries?.length ? (
                <div className="space-y-1.5 max-h-52 overflow-y-auto font-mono text-[11.5px]">
                  {nc.hostsEntries.map((he, i) => (
                    <div
                      key={i}
                      className="px-2.5 py-1.5 rounded-lg flex items-center justify-between gap-2"
                      style={{
                        backgroundColor: he.suspicious ? 'var(--red-soft)' : 'var(--bg-code)',
                        color: he.suspicious ? 'var(--red)' : 'var(--text-primary)',
                      }}
                    >
                      <span className="font-semibold shrink-0">{he.ip}</span>
                      <span className="truncate flex-1">{he.hostnames.join(' ')}</span>
                      {he.suspicious && (
                        <span className="px-1.5 py-0.5 rounded text-[10px] font-sans font-bold shrink-0" style={{ backgroundColor: 'var(--red-solid)', color: '#fff' }}>
                          疑似劫持
                        </span>
                      )}
                    </div>
                  ))}
                </div>
              ) : (
                <div className="text-[12px]" style={{ color: 'var(--text-tertiary)' }}>
                  无非默认 Hosts 映射条目。
                </div>
              )}
            </div>

            <div className="rounded-xl p-4 space-y-2" style={{ backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }}>
              <div className="text-[13px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                ARP 局域网邻居缓存 ({nc?.arpNeighbors?.length || 0} 台同网段设备)
              </div>
              {nc?.arpNeighbors?.length ? (
                <div className="space-y-1 max-h-52 overflow-y-auto font-mono text-[11.5px]">
                  {nc.arpNeighbors.map((arp, i) => (
                    <div
                      key={i}
                      className="px-2.5 py-1.5 rounded-lg flex items-center justify-between gap-2"
                      style={{ backgroundColor: 'var(--bg-code)' }}
                    >
                      <button
                        onClick={() => onHuntIoc?.(arp.ip)}
                        className="font-semibold hover:underline cursor-pointer"
                        style={{ color: 'var(--accent)' }}
                      >
                        {arp.ip}
                      </button>
                      <span style={{ color: 'var(--text-secondary)' }}>{arp.mac}</span>
                      <span className="text-[10.5px]" style={{ color: 'var(--text-tertiary)' }}>
                        {arp.iface} {arp.state || ''}
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="text-[12px]" style={{ color: 'var(--text-tertiary)' }}>
                  未采集到 ARP 邻居表。
                </div>
              )}
            </div>
          </div>
        )}
      </div>

      {/* Card 4: Disk Partitions */}
      {disks.length > 0 && (
        <div className="apple-card rounded-2xl p-6 space-y-3">
          <h3 className="text-[15.5px] font-semibold flex items-center gap-2" style={{ color: 'var(--text-primary)' }}>
            <HardDrive className="w-4 h-4" style={{ color: 'var(--accent)' }} />
            磁盘分区与存储容量 ({disks.length})
          </h3>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
            {disks.map((d, i) => (
              <div
                key={`${d.mountPoint}_${i}`}
                className="rounded-xl p-3.5 space-y-2"
                style={{ backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[13px] font-bold" style={{ color: 'var(--text-primary)' }}>
                    {d.mountPoint}
                  </span>
                  <span className="px-2 py-0.5 rounded-full font-mono text-[10.5px]" style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }}>
                    {d.fsType || 'disk'}
                  </span>
                </div>
                <div className="text-[11px] font-mono truncate" style={{ color: 'var(--text-tertiary)' }}>
                  {d.device}
                </div>
                <div className="h-2 rounded-full overflow-hidden" style={{ backgroundColor: 'var(--bg-subtle)' }}>
                  <div
                    className="h-full rounded-full"
                    style={{
                      width: `${Math.min(100, d.usedPercent)}%`,
                      backgroundColor: d.usedPercent >= 90 ? 'var(--red-solid)' : d.usedPercent >= 75 ? 'var(--orange-solid)' : 'var(--accent)',
                    }}
                  />
                </div>
                <div className="flex items-center justify-between font-mono text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                  <span>
                    已用 {d.usedGb} GB / {d.totalGb} GB
                  </span>
                  <strong style={{ color: d.usedPercent >= 90 ? 'var(--red)' : 'var(--text-primary)' }}>
                    {d.usedPercent}%
                  </strong>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

function useMemoPrimaryIface(host: HostTriageSnapshot): { name: string; ip: string; mac: string } {
  const ifaces = host.networkConfig?.interfaces || [];
  const preferred =
    ifaces.find((i) => i.status === 'UP' && i.ipv4.length > 0 && i.name !== 'lo' && i.name !== 'lo0' && i.type !== 'Loopback' && i.type !== 'Virtual / Bridge') ||
    ifaces.find((i) => i.ipv4.length > 0 && i.name !== 'lo' && i.name !== 'lo0') ||
    ifaces[0];
  return {
    name: preferred?.name || '',
    ip: preferred?.ipv4[0]?.split('/')[0] || host.metadata.ips[0] || '',
    mac: preferred?.mac || '',
  };
}
