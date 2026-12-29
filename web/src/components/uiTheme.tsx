import React from 'react';
import {
  Building2,
  FileCode2,
  Globe,
  Link2,
  Monitor,
  Server,
  ShieldAlert,
  User,
  Users,
} from 'lucide-react';
import type { ADNode, NodeType, RiskCategory, RiskSeverity } from '../types/snapshot';

export const NODE_STYLE_META: Record<
  NodeType,
  {
    label: string;
    color: string;
    bgClass: string;
    textClass: string;
    borderClass: string;
  }
> = {
  User: {
    label: '域用户',
    color: '#06b6d4',
    bgClass: 'bg-cyan-500/15',
    textClass: 'text-cyan-300',
    borderClass: 'border-cyan-500/30',
  },
  Group: {
    label: '安全组',
    color: '#f59e0b',
    bgClass: 'bg-amber-500/15',
    textClass: 'text-amber-300',
    borderClass: 'border-amber-500/30',
  },
  Computer: {
    label: '计算机',
    color: '#6366f1',
    bgClass: 'bg-indigo-500/15',
    textClass: 'text-indigo-300',
    borderClass: 'border-indigo-500/30',
  },
  Domain: {
    label: '域根',
    color: '#a855f7',
    bgClass: 'bg-purple-500/15',
    textClass: 'text-purple-300',
    borderClass: 'border-purple-500/30',
  },
  OU: {
    label: '组织单位 (OU)',
    color: '#10b981',
    bgClass: 'bg-emerald-500/15',
    textClass: 'text-emerald-300',
    borderClass: 'border-emerald-500/30',
  },
  GPO: {
    label: '组策略 (GPO)',
    color: '#ec4899',
    bgClass: 'bg-pink-500/15',
    textClass: 'text-pink-300',
    borderClass: 'border-pink-500/30',
  },
  Trust: {
    label: '域信任',
    color: '#14b8a6',
    bgClass: 'bg-teal-500/15',
    textClass: 'text-teal-300',
    borderClass: 'border-teal-500/30',
  },
};

export const SEVERITY_META: Record<
  RiskSeverity,
  {
    label: string;
    color: string;
    badgeClass: string;
    dotClass: string;
  }
> = {
  critical: {
    label: '严重',
    color: '#f43f5e',
    badgeClass: 'bg-rose-500/15 text-rose-300 border-rose-500/35',
    dotClass: 'bg-rose-500',
  },
  high: {
    label: '高危',
    color: '#f97316',
    badgeClass: 'bg-orange-500/15 text-orange-300 border-orange-500/35',
    dotClass: 'bg-orange-500',
  },
  medium: {
    label: '中危',
    color: '#eab308',
    badgeClass: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
    dotClass: 'bg-amber-400',
  },
  low: {
    label: '低危',
    color: '#38bdf8',
    badgeClass: 'bg-sky-500/15 text-sky-300 border-sky-500/35',
    dotClass: 'bg-sky-400',
  },
};

export const CATEGORY_LABELS: Record<RiskCategory, string> = {
  privilege_path: '提权路径',
  acl: '权限与 ACL',
  kerberos: 'Kerberos 认证',
  delegation: '委派配置',
  trust_gpo: 'GPO 与域信任',
  hygiene: '账号与资产治理',
};

export function NodeTypeIcon({
  type,
  isDC,
  className = 'w-4 h-4',
}: {
  type: NodeType;
  isDC?: boolean;
  className?: string;
}) {
  switch (type) {
    case 'User':
      return <User className={className} />;
    case 'Group':
      return <Users className={className} />;
    case 'Computer':
      return isDC ? <Server className={className} /> : <Monitor className={className} />;
    case 'Domain':
      return <Globe className={className} />;
    case 'OU':
      return <Building2 className={className} />;
    case 'GPO':
      return <FileCode2 className={className} />;
    case 'Trust':
      return <Link2 className={className} />;
    default:
      return <ShieldAlert className={className} />;
  }
}

export function SeverityBadge({ severity }: { severity: RiskSeverity }) {
  const m = SEVERITY_META[severity];
  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2 py-0.5 text-xs font-medium rounded-md border ${m.badgeClass}`}
    >
      <span className={`w-1.5 h-1.5 rounded-full ${m.dotClass}`} />
      {m.label}
    </span>
  );
}

export function NodeTypeBadge({ node }: { node: ADNode }) {
  const m = NODE_STYLE_META[node.type] || NODE_STYLE_META.User;
  return (
    <span
      className={`inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-medium rounded border ${m.bgClass} ${m.textClass} ${m.borderClass}`}
    >
      <NodeTypeIcon type={node.type} isDC={Boolean(node.properties?.isDC)} className="w-3 h-3" />
      {node.properties?.isDC ? '域控 DC' : m.label}
    </span>
  );
}

export function shortNodeName(node: ADNode | undefined): string {
  if (!node) return 'Unknown';
  const name = node.name;
  if (node.type === 'User' || node.type === 'Group') {
    return name.split('@')[0] || name;
  }
  if (node.type === 'Computer') {
    return name.split('.')[0] || name;
  }
  return name;
}

export function formatIsoShort(iso: string | null | undefined): string {
  if (!iso) return '从未 / 未知';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().slice(0, 10);
}
