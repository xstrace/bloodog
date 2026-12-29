import React, { useRef, useState } from 'react';
import {
  Check,
  Copy,
  FileUp,
  Layers,
  Lock,
  Network,
  Play,
  Server,
  Shield,
  ShieldCheck,
  Sparkles,
  Terminal,
} from 'lucide-react';

interface UploadLandingProps {
  onFilesSelected: (files: FileList) => Promise<void>;
  onLoadFullDemo: () => void;
  onLoadAdDemo: () => void;
  onLoadHostDemo: () => void;
  onOpenToolbox: () => void;
  error: string | null;
  loading: boolean;
}

const COLLECTOR_TABS = [
  {
    id: 'linux',
    label: 'Linux (单文件 sh)',
    cmd: 'sudo bash collectors/triage_linux.sh',
    note: '零依赖纯 Bash（无需 python/jq），自动采集进程树、网络连接、Cron/Systemd/SSH Key/Preload、登录历史与 /tmp 可疑文件，打包成单个 .zip。',
  },
  {
    id: 'windows',
    label: 'Windows (单文件 ps1)',
    cmd: 'powershell -ExecutionPolicy Bypass -File collectors\\triage_windows.ps1',
    note: '零依赖原生 PowerShell 5.1/7，采集进程命令行、端口连接、计划任务/服务/Run注册表/WMI订阅、最近 7 天高危安全/PowerShell事件与历史命令，输出 .zip。',
  },
  {
    id: 'macos',
    label: 'macOS (单文件 sh)',
    cmd: 'sudo bash collectors/triage_macos.sh',
    note: '零依赖纯 Bash，采集进程、lsof 网络外联、LaunchAgents/LaunchDaemons、Cron、SSH Keys、管理员账号与 zsh 历史，输出 .zip。',
  },
  {
    id: 'ad',
    label: 'AD 域 (单文件 py)',
    cmd: 'python3 collectors/ad_collect.py',
    note: '单文件跨平台 Python 只读采集器（无参数运行直接启动交互向导，按提示输入即可），强制 read_only + 分页限流，绝不损坏生产域控。',
  },
] as const;

export function UploadLanding({
  onFilesSelected,
  onLoadFullDemo,
  onLoadAdDemo,
  onLoadHostDemo,
  onOpenToolbox,
  error,
  loading,
}: UploadLandingProps) {
  const inputRef = useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = useState(false);
  const [activeTab, setActiveTab] = useState<(typeof COLLECTOR_TABS)[number]['id']>('linux');
  const [copied, setCopied] = useState(false);

  const currentTab = COLLECTOR_TABS.find((t) => t.id === activeTab) || COLLECTOR_TABS[0];

  const handleFiles = async (files: FileList | null) => {
    if (!files || files.length === 0) return;
    await onFilesSelected(files);
  };

  const handleCopy = () => {
    navigator.clipboard?.writeText(currentTab.cmd);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div className="min-h-screen bg-tactical-grid flex flex-col justify-between px-6 py-9">
      <div className="max-w-5xl w-full mx-auto my-auto space-y-7">
        {/* Brand Header */}
        <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-5">
          <div className="space-y-2.5">
            <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-cyan-500/10 border border-cyan-500/25 text-cyan-300 text-xs font-medium">
              <ShieldCheck className="w-3.5 h-3.5" />
              单文件离线应急响应工作台 · AD 域 + 多机主机取证 + 案情故事板
            </div>
            <div className="flex items-center gap-3.5">
              <div className="w-12 h-12 rounded-xl bg-gradient-to-br from-cyan-500 to-indigo-600 flex items-center justify-center shadow-lg shadow-cyan-500/20">
                <Network className="w-6 h-6 text-white" />
              </div>
              <div>
                <h1 className="text-3xl font-bold tracking-tight text-white">
                  BloodDog IR
                </h1>
                <p className="text-slate-400 text-sm">
                  离线可视化安全评估与多源应急取证分析平台（零服务端 · 双击即用）
                </p>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={onOpenToolbox}
              className="inline-flex items-center gap-1.5 px-3.5 py-2.5 rounded-xl bg-slate-800/90 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs font-medium transition cursor-pointer"
            >
              <Sparkles className="w-4 h-4 text-amber-400" />
              离线解码 / 速查箱
            </button>
            <button
              onClick={onLoadFullDemo}
              disabled={loading}
              className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-sm transition shadow-lg shadow-cyan-500/25 cursor-pointer disabled:opacity-50"
            >
              <Play className="w-4 h-4 fill-current" />
              全场景联合演练 (AD + 3台主机)
            </button>
          </div>
        </div>

        {/* Main Universal Evidence Dropzone */}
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
          className={`panel-card rounded-2xl p-10 text-center cursor-pointer transition-all duration-200 border-2 border-dashed ${
            dragging
              ? 'border-cyan-400 bg-cyan-500/10 scale-[1.005]'
              : 'border-slate-700/80 hover:border-cyan-500/60 hover:bg-slate-900/60'
          }`}
        >
          <input
            ref={inputRef}
            type="file"
            multiple
            accept=".zip,.json,.gz,.json.gz"
            className="hidden"
            onChange={(e) => handleFiles(e.target.files)}
          />

          <div className="w-16 h-16 mx-auto mb-4 rounded-2xl bg-slate-800/90 border border-slate-700 flex items-center justify-center text-cyan-400">
            <FileUp className="w-8 h-8" />
          </div>

          <h2 className="text-xl font-semibold text-white mb-2">
            {loading ? '正在本地解压并自动识别证据类型...' : '拖入任意取证包 / 快照文件（支持一次多选）'}
          </h2>
          <p className="text-slate-400 text-sm max-w-2xl mx-auto mb-5">
            自动识别{' '}
            <code className="px-1.5 py-0.5 rounded bg-slate-800 text-cyan-300">AD 域快照 (.json.gz)</code>
            、{' '}
            <code className="px-1.5 py-0.5 rounded bg-slate-800 text-emerald-300">Linux / Windows / macOS 主机应急包 (.zip)</code>
            ，支持同时拖入多台主机自动触发「多机稀有度对比 (Stacking)」。所有计算 100% 在本地浏览器内存完成，数据绝不外传。
          </p>

          <div className="flex flex-wrap items-center justify-center gap-3 text-xs">
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                onLoadAdDemo();
              }}
              className="px-3 py-1.5 rounded-lg bg-slate-800/90 hover:bg-slate-700 border border-slate-700 text-slate-200 cursor-pointer inline-flex items-center gap-1.5"
            >
              <Network className="w-3.5 h-3.5 text-cyan-400" />
              仅体验 AD 域安全演练
            </button>
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                onLoadHostDemo();
              }}
              className="px-3 py-1.5 rounded-lg bg-slate-800/90 hover:bg-slate-700 border border-slate-700 text-slate-200 cursor-pointer inline-flex items-center gap-1.5"
            >
              <Server className="w-3.5 h-3.5 text-emerald-400" />
              仅体验 3 台主机多机应急演练
            </button>
          </div>

          {error && (
            <div className="mt-5 max-w-xl mx-auto px-4 py-3 rounded-xl bg-rose-500/15 border border-rose-500/35 text-rose-200 text-sm text-left">
              <strong>解析失败：</strong> {error}
            </div>
          )}
        </div>

        {/* Single-File Collector Quick Reference */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <div className="lg:col-span-2 panel-card rounded-xl p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-200">
                <Terminal className="w-4 h-4 text-cyan-400" />
                单文件零门槛采集器（发给运维直接跑）
              </div>
              <div className="flex items-center gap-1">
                {COLLECTOR_TABS.map((t) => (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => setActiveTab(t.id)}
                    className={`px-2 py-1 rounded-md text-[11px] font-medium cursor-pointer transition ${
                      activeTab === t.id
                        ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/40'
                        : 'bg-slate-900 text-slate-400 border border-slate-800 hover:text-slate-200'
                    }`}
                  >
                    {t.label}
                  </button>
                ))}
              </div>
            </div>
            <div className="relative">
              <pre className="p-3.5 pr-20 rounded-lg bg-[#070b13] border border-slate-800 text-xs text-cyan-300 overflow-x-auto leading-relaxed">
                <code>{currentTab.cmd}</code>
              </pre>
              <button
                type="button"
                onClick={handleCopy}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-xs bg-slate-800 hover:bg-slate-700 text-slate-200 transition cursor-pointer"
              >
                {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                {copied ? '已复制' : '复制'}
              </button>
            </div>
            <p className="text-xs text-slate-400 leading-relaxed">{currentTab.note}</p>
          </div>

          <div className="panel-card rounded-xl p-5 flex flex-col justify-between space-y-3">
            <div className="space-y-2">
              <h3 className="text-sm font-semibold text-slate-200 flex items-center gap-1.5">
                <Layers className="w-4 h-4 text-amber-400" />
                一体化应急分析能力
              </h3>
              <ul className="text-xs text-slate-400 space-y-1.5">
                <li className="flex items-center gap-1.5">
                  <Lock className="w-3 h-3 text-emerald-400 shrink-0" />
                  100% 本地离线，支持直接双击打开
                </li>
                <li className="flex items-center gap-1.5">
                  <Shield className="w-3 h-3 text-cyan-400 shrink-0" />
                  AD 权限路径 + 双快照基线 Diff
                </li>
                <li>• 主机进程树、外联拓扑、持久化与时间线</li>
                <li>• 多机批量稀有度对比 (Stacking) + 案情报告</li>
              </ul>
            </div>
            <div className="text-[11px] text-slate-500 pt-2 border-t border-slate-800/80">
              内置 PowerShell -enc 解码 & 跨证据 IOC 反查
            </div>
          </div>
        </div>
      </div>

      <footer className="max-w-5xl w-full mx-auto pt-5 text-center text-xs text-slate-500">
        BloodDog IR Workbench — 仅用于授权的安全风险评估、应急响应取证与防御加固
      </footer>
    </div>
  );
}
