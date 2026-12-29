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

export type ThemeMode = 'light' | 'dark';

export interface GraphPalette {
  canvasBg: string;
  labelColor: string;
  labelBg: string;
  edgeLabelColor: string;
  dangerLabelColor: string;
  nodeBorder: string;
  compoundBg: string;
  compoundHeaderBg: string;
  compoundHeaderText: string;
  clusterBg: string;
  clusterText: string;
  collapseBg: string;
  collapseText: string;
  treeEdge: string;
  treeArrow: string;
  exportBg: string;
}

export function getGraphPalette(theme: ThemeMode): GraphPalette {
  if (theme === 'dark') {
    return {
      canvasBg: '#161618',
      labelColor: '#f5f5f7',
      labelBg: '#1c1c1f',
      edgeLabelColor: '#d1d1d6',
      dangerLabelColor: '#ff6961',
      nodeBorder: '#222225',
      compoundBg: '#222225',
      compoundHeaderBg: '#2c2c30',
      compoundHeaderText: '#f5f5f7',
      clusterBg: '#2c2c30',
      clusterText: '#64d2ff',
      collapseBg: '#2c2c30',
      collapseText: '#a1a1a6',
      treeEdge: '#48484a',
      treeArrow: '#636366',
      exportBg: '#161618',
    };
  }
  return {
    canvasBg: '#f5f5f7',
    labelColor: '#1d1d1f',
    labelBg: '#ffffff',
    edgeLabelColor: '#3a3a3c',
    dangerLabelColor: '#c92a2a',
    nodeBorder: '#ffffff',
    compoundBg: '#ffffff',
    compoundHeaderBg: '#f2f2f7',
    compoundHeaderText: '#1d1d1f',
    clusterBg: '#ffffff',
    clusterText: '#007aff',
    collapseBg: '#f2f2f7',
    collapseText: '#6e6e73',
    treeEdge: '#c7c7cc',
    treeArrow: '#aeaeb2',
    exportBg: '#f5f5f7',
  };
}

export const NODE_STYLE_META: Record<
  NodeType,
  {
    label: string;
    color: string;
    softVar: string;
    textVar: string;
    borderVar: string;
  }
> = {
  User: {
    label: '域用户',
    color: '#007aff',
    softVar: 'var(--accent-soft)',
    textVar: 'var(--accent)',
    borderVar: 'var(--accent-border)',
  },
  Group: {
    label: '安全组',
    color: '#ff9500',
    softVar: 'var(--orange-soft)',
    textVar: 'var(--orange)',
    borderVar: 'var(--orange-border)',
  },
  Computer: {
    label: '计算机',
    color: '#5856d6',
    softVar: 'var(--indigo-soft)',
    textVar: 'var(--indigo)',
    borderVar: 'var(--indigo-border)',
  },
  Domain: {
    label: '域根',
    color: '#af52de',
    softVar: 'var(--purple-soft)',
    textVar: 'var(--purple)',
    borderVar: 'var(--purple-border)',
  },
  OU: {
    label: '组织单位 (OU)',
    color: '#34c759',
    softVar: 'var(--green-soft)',
    textVar: 'var(--green)',
    borderVar: 'var(--green-border)',
  },
  GPO: {
    label: '组策略 (GPO)',
    color: '#ff2d55',
    softVar: 'var(--pink-soft)',
    textVar: 'var(--pink)',
    borderVar: 'var(--pink-border)',
  },
  Trust: {
    label: '域信任',
    color: '#30b0c7',
    softVar: 'var(--teal-soft)',
    textVar: 'var(--teal)',
    borderVar: 'var(--teal-border)',
  },
};

export const SEVERITY_META: Record<
  RiskSeverity,
  {
    label: string;
    color: string;
    softVar: string;
    textVar: string;
    borderVar: string;
    dotColor: string;
  }
> = {
  critical: {
    label: '严重',
    color: '#ff3b30',
    softVar: 'var(--red-soft)',
    textVar: 'var(--red)',
    borderVar: 'var(--red-border)',
    dotColor: 'var(--red-solid)',
  },
  high: {
    label: '高危',
    color: '#ff9500',
    softVar: 'var(--orange-soft)',
    textVar: 'var(--orange)',
    borderVar: 'var(--orange-border)',
    dotColor: 'var(--orange-solid)',
  },
  medium: {
    label: '中危',
    color: '#f59e0b',
    softVar: 'var(--amber-soft)',
    textVar: 'var(--amber)',
    borderVar: 'var(--amber-border)',
    dotColor: 'var(--amber-solid)',
  },
  low: {
    label: '低危',
    color: '#007aff',
    softVar: 'var(--accent-soft)',
    textVar: 'var(--accent)',
    borderVar: 'var(--accent-border)',
    dotColor: 'var(--accent)',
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
      className="inline-flex items-center gap-1.5 px-2.5 py-0.5 text-[11px] font-semibold rounded-full"
      style={{
        backgroundColor: m.softVar,
        color: m.textVar,
      }}
    >
      <span
        className="w-1.5 h-1.5 rounded-full shrink-0"
        style={{ backgroundColor: m.dotColor }}
      />
      {m.label}
    </span>
  );
}

export function NodeTypeBadge({ node }: { node: ADNode }) {
  const m = NODE_STYLE_META[node.type] || NODE_STYLE_META.User;
  return (
    <span
      className="inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-medium rounded-full"
      style={{
        backgroundColor: m.softVar,
        color: m.textVar,
      }}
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
