import React, { useRef, useState } from 'react';
import {
  Check,
  Copy,
  FileUp,
  Lock,
  Network,
  Play,
  Shield,
  ShieldCheck,
  Terminal,
} from 'lucide-react';

interface UploadLandingProps {
  onFileSelected: (file: File) => Promise<void>;
  onLoadDemo: () => void;
  error: string | null;
  loading: boolean;
}

const COLLECT_CMD = `python3 collector/bloodog_collect.py -d corp.local --dc 10.0.0.10 -u audit_user -o corp_snapshot.json.gz`;

export function UploadLanding({
  onFileSelected,
  onLoadDemo,
  error,
  loading,
}: UploadLandingProps) {
  const inputRef = useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = useState(false);
  const [copied, setCopied] = useState(false);

  const handleFiles = async (files: FileList | null) => {
    if (!files || files.length === 0) return;
    await onFileSelected(files[0]);
  };

  const handleCopy = () => {
    navigator.clipboard?.writeText(COLLECT_CMD);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div className="min-h-screen bg-tactical-grid flex flex-col justify-between px-6 py-10">
      <div className="max-w-5xl w-full mx-auto my-auto space-y-8">
        {/* Brand Header */}
        <div className="flex flex-col md:flex-row md:items-end justify-between gap-6">
          <div className="space-y-3">
            <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-cyan-500/10 border border-cyan-500/25 text-cyan-300 text-xs font-medium">
              <ShieldCheck className="w-3.5 h-3.5" />
              纯浏览器本地分析 · 零后端 · 严格只读 AD 审计
            </div>
            <div className="flex items-center gap-3.5">
              <div className="w-12 h-12 rounded-xl bg-gradient-to-br from-cyan-500 to-indigo-600 flex items-center justify-center shadow-lg shadow-cyan-500/20">
                <Network className="w-6 h-6 text-white" />
              </div>
              <div>
                <h1 className="text-3xl font-bold tracking-tight text-white">
                  BloodDog
                </h1>
                <p className="text-slate-400 text-sm">
                  轻量级 Active Directory 身份资产可视化与安全风险分析平台
                </p>
              </div>
            </div>
          </div>

          <button
            onClick={onLoadDemo}
            disabled={loading}
            className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-sm transition shadow-lg shadow-cyan-500/25 cursor-pointer disabled:opacity-50"
          >
            <Play className="w-4 h-4 fill-current" />
            立即体验模拟企业域快照
          </button>
        </div>

        {/* Main Upload Dropzone */}
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setDragging(true);
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragging(false);
            handleFiles(e.dataTransfer.files);
          }}
          onClick={() => inputRef.current?.click()}
          className={`panel-card rounded-2xl p-10 md:p-14 text-center cursor-pointer transition-all duration-200 border-2 border-dashed ${
            dragging
              ? 'border-cyan-400 bg-cyan-500/10 scale-[1.005]'
              : 'border-slate-700/80 hover:border-cyan-500/60 hover:bg-slate-900/60'
          }`}
        >
          <input
            ref={inputRef}
            type="file"
            accept=".json,.gz,.json.gz"
            className="hidden"
            onChange={(e) => handleFiles(e.target.files)}
          />

          <div className="w-16 h-16 mx-auto mb-5 rounded-2xl bg-slate-800/90 border border-slate-700 flex items-center justify-center text-cyan-400">
            <FileUp className="w-8 h-8" />
          </div>

          <h2 className="text-xl font-semibold text-white mb-2">
            {loading ? '正在本地解压并构建身份关系图谱...' : '拖入 AD 快照文件，或点击选择上传'}
          </h2>
          <p className="text-slate-400 text-sm max-w-lg mx-auto mb-6">
            支持 BloodDog Python 采集器导出的{' '}
            <code className="px-1.5 py-0.5 rounded bg-slate-800 text-cyan-300">.json.gz</code>{' '}
            或{' '}
            <code className="px-1.5 py-0.5 rounded bg-slate-800 text-cyan-300">.json</code>{' '}
            格式快照。所有解析、规则审计和图谱路径计算均在您的浏览器内存中完成，数据绝不上传至任何服务器。
          </p>

          <div className="inline-flex items-center gap-4 text-xs text-slate-400">
            <span className="inline-flex items-center gap-1.5">
              <Lock className="w-3.5 h-3.5 text-emerald-400" />
              100% 本地离线计算
            </span>
            <span className="text-slate-700">|</span>
            <span className="inline-flex items-center gap-1.5">
              <Shield className="w-3.5 h-3.5 text-cyan-400" />
              内置 18 项 AD 安全审计规则
            </span>
            <span className="text-slate-700">|</span>
            <span className="inline-flex items-center gap-1.5">
              <Network className="w-3.5 h-3.5 text-amber-400" />
              自动追踪 Tier-0 提权链路
            </span>
          </div>

          {error && (
            <div className="mt-6 max-w-xl mx-auto px-4 py-3 rounded-xl bg-rose-500/15 border border-rose-500/35 text-rose-200 text-sm text-left">
              <strong>解析失败：</strong> {error}
            </div>
          )}
        </div>

        {/* Collector CLI Quick Reference */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="md:col-span-2 panel-card rounded-xl p-5 space-y-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-200">
                <Terminal className="w-4 h-4 text-cyan-400" />
                如何采集真实 AD 域快照（跨平台 Python，严格只读）
              </div>
              <button
                type="button"
                onClick={handleCopy}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs bg-slate-800 hover:bg-slate-700 text-slate-300 transition cursor-pointer"
              >
                {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                {copied ? '已复制' : '复制命令'}
              </button>
            </div>
            <pre className="p-3.5 rounded-lg bg-[#070b13] border border-slate-800 text-xs text-cyan-300 overflow-x-auto leading-relaxed">
              <code>{COLLECT_CMD}</code>
            </pre>
            <p className="text-xs text-slate-400">
              默认使用加密 LDAPS (636)、分页查询 (500条/页) 与限流保护，仅需普通只读域账号，零写入操作、不扫描内网终端，保护生产域控稳定。
            </p>
          </div>

          <div className="panel-card rounded-xl p-5 flex flex-col justify-between space-y-3">
            <div className="space-y-2">
              <h3 className="text-sm font-semibold text-slate-200">覆盖分析维度</h3>
              <ul className="text-xs text-slate-400 space-y-1.5">
                <li>• 用户 / 组 / 计算机 / OU / GPO / 信任全景盘点</li>
                <li>• 二进制 DACL 权限解析与 Tier-0 最短提权路径</li>
                <li>• 无约束 / 约束 / RBCD 委派拓扑可视化</li>
                <li>• Kerberoasting / AS-REP / LAPS / 僵尸资产巡检</li>
              </ul>
            </div>
            <div className="text-[11px] text-slate-500 pt-2 border-t border-slate-800/80">
              Schema v1.0 · 支持导入压缩包与交互式导出 PNG 图谱
            </div>
          </div>
        </div>
      </div>

      <footer className="max-w-5xl w-full mx-auto pt-6 text-center text-xs text-slate-500">
        BloodDog AD Identity Security Analyzer — 仅用于授权的域安全评估、资产梳理与防御加固
      </footer>
    </div>
  );
}
