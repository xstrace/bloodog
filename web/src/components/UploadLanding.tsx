import React, { useRef, useState } from 'react';
import {
  Check,
  Copy,
  FileSearch,
  FileUp,
  Lock,
  Moon,
  Network,
  Play,
  Server,
  Shield,
  Sun,
  Terminal,
  Wrench,
} from 'lucide-react';
import type { ThemeMode } from './uiTheme';

interface UploadLandingProps {
  theme: ThemeMode;
  onToggleTheme: () => void;
  onFilesSelected: (files: FileList) => Promise<void>;
  onLoadFullDemo: () => void;
  onLoadAdDemo: () => void;
  onLoadHostDemo: () => void;
  onOpenArtifactAnalyzer: () => void;
  onOpenToolbox: () => void;
  error: string | null;
  loading: boolean;
}

const COLLECTOR_TABS = [
  {
    id: 'linux',
    label: 'Linux',
    cmd: 'sudo bash collectors/triage_linux.sh',
    note: '零依赖纯 Bash，采集进程树、网络连接、Cron/Systemd/SSH Key/Preload、登录历史与 /tmp 可疑文件，输出单个 .zip。',
  },
  {
    id: 'windows',
    label: 'Windows',
    cmd: 'powershell -ExecutionPolicy Bypass -File collectors\\triage_windows.ps1',
    note: '零依赖原生 PowerShell，采集进程命令行、端口连接、计划任务/服务/Run/WMI、近 7 天高危安全事件与命令历史，输出 .zip。',
  },
  {
    id: 'macos',
    label: 'macOS',
    cmd: 'sudo bash collectors/triage_macos.sh',
    note: '零依赖纯 Bash，采集进程、lsof 外联、LaunchAgents/Daemons、Cron、SSH Keys、管理员与 zsh 历史，输出 .zip。',
  },
  {
    id: 'ad',
    label: 'AD 域',
    cmd: 'python3 collectors/ad_collect.py',
    note: '单文件跨平台 Python 只读采集器（无参数运行直接启动中文交互向导），强制 read_only + 分页限流，绝不干扰域控。',
  },
] as const;

export function UploadLanding({
  theme,
  onToggleTheme,
  onFilesSelected,
  onLoadFullDemo,
  onLoadAdDemo,
  onLoadHostDemo,
  onOpenArtifactAnalyzer,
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
    <div className="min-h-screen flex flex-col justify-between bg-[var(--bg-canvas)] text-[var(--text-primary)]">
      {/* Minimal Translucent Top Bar */}
      <header className="h-14 sticky top-0 z-20 apple-glass-bar px-6 flex items-center justify-between">
        <div className="flex items-center gap-2.5">
          <div
            className="w-7 h-7 rounded-lg flex items-center justify-center text-white shadow-sm"
            style={{ background: 'linear-gradient(135deg, #007AFF 0%, #5856D6 100%)' }}
          >
            <Network className="w-4 h-4" />
          </div>
          <span className="text-[15px] font-semibold tracking-tight">BloodDog</span>
          <span className="text-xs px-2 py-0.5 rounded-full bg-[var(--bg-subtle)] text-[var(--text-secondary)] font-medium">
            IR Workbench
          </span>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={onOpenToolbox}
            className="apple-btn-secondary px-3 py-1.5 text-xs inline-flex items-center gap-1.5"
          >
            <Wrench className="w-3.5 h-3.5 text-[var(--text-secondary)]" />
            应急工具箱
          </button>
          <button
            onClick={onToggleTheme}
            className="apple-btn-secondary p-2 inline-flex items-center justify-center"
            title={theme === 'light' ? '切换深色模式' : '切换浅色模式'}
          >
            {theme === 'light' ? (
              <Moon className="w-3.5 h-3.5 text-[var(--text-secondary)]" />
            ) : (
              <Sun className="w-3.5 h-3.5 text-[var(--amber)]" />
            )}
          </button>
        </div>
      </header>

      {/* Main Content */}
      <main className="max-w-4xl w-full mx-auto px-6 py-12 my-auto space-y-8">
        {/* Hero */}
        <div className="text-center space-y-4">
          <div
            className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-medium"
            style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }}
          >
            <Lock className="w-3 h-3" />
            纯浏览器离线计算 · 数据绝不上传 · 双击即用
          </div>

          <h1 className="text-4xl sm:text-[42px] font-semibold tracking-tight text-[var(--text-primary)] leading-[1.15]">
            清晰洞察每一条权限与入侵路径
          </h1>
          <p className="text-[15px] text-[var(--text-secondary)] max-w-2xl mx-auto leading-relaxed">
            支持 AD 域身份安全评估、Linux / Windows / macOS 多机应急取证与案情溯源报告。
            将只读采集文件拖入下方，即可在本地展开可视化分析。
          </p>

          <div className="flex flex-wrap items-center justify-center gap-3 pt-2">
            <button
              onClick={onLoadFullDemo}
              disabled={loading}
              className="apple-btn-primary px-5 py-2.5 text-[13px] inline-flex items-center gap-2 shadow-sm disabled:opacity-50"
            >
              <Play className="w-3.5 h-3.5 fill-current" />
              全场景联合演练（AD 域 + 3 台主机）
            </button>
            <button
              onClick={onLoadAdDemo}
              disabled={loading}
              className="apple-btn-secondary px-4 py-2.5 text-[13px] inline-flex items-center gap-1.5"
            >
              <Network className="w-3.5 h-3.5 text-[var(--accent)]" />
              仅体验 AD 域
            </button>
            <button
              onClick={onLoadHostDemo}
              disabled={loading}
              className="apple-btn-secondary px-4 py-2.5 text-[13px] inline-flex items-center gap-1.5"
            >
              <Server className="w-3.5 h-3.5 text-[var(--green)]" />
              仅体验多机取证
            </button>
            <button
              onClick={onOpenArtifactAnalyzer}
              disabled={loading}
              className="apple-btn-secondary px-4 py-2.5 text-[13px] inline-flex items-center gap-1.5"
            >
              <FileSearch className="w-3.5 h-3.5 text-[var(--purple)]" />
              文件与载荷万能分析
            </button>
          </div>
        </div>

        {/* Clean Apple Dropzone Card */}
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
          className="apple-card rounded-2xl p-10 text-center cursor-pointer transition-all duration-200"
          style={{
            borderWidth: '1.5px',
            borderStyle: 'dashed',
            borderColor: dragging ? 'var(--accent)' : 'var(--border-strong)',
            backgroundColor: dragging ? 'var(--accent-soft)' : 'var(--bg-surface)',
          }}
        >
          <input
            ref={inputRef}
            type="file"
            multiple
            className="hidden"
            onChange={(e) => handleFiles(e.target.files)}
          />

          <div
            className="w-12 h-12 mx-auto mb-4 rounded-2xl flex items-center justify-center"
            style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }}
          >
            <FileUp className="w-6 h-6" />
          </div>

          <h2 className="text-[17px] font-semibold text-[var(--text-primary)] mb-1.5">
            {loading ? '正在本地解析文件...' : '拖入任意证据包、二进制程序或脚本文件'}
          </h2>
          <p className="text-[13px] text-[var(--text-secondary)] max-w-xl mx-auto leading-relaxed">
            智能识别 AD 快照（<code className="px-1.5 py-0.5 rounded bg-[var(--bg-code)] text-[var(--text-primary)] text-xs">.json.gz</code>）、主机取证包（<code className="px-1.5 py-0.5 rounded bg-[var(--bg-code)] text-[var(--text-primary)] text-xs">.zip</code>）以及任意 Windows PE / Linux ELF / macOS Mach-O / PDF / 脚本文件并自动分流解析。
          </p>

          {error && (
            <div
              className="mt-5 max-w-xl mx-auto px-4 py-3 rounded-xl text-xs text-left"
              style={{
                backgroundColor: 'var(--red-soft)',
                color: 'var(--red)',
                border: '1px solid var(--red-border)',
              }}
            >
              <strong>无法解析：</strong> {error}
            </div>
          )}
        </div>

        {/* Single-File Collectors & Highlights */}
        <div className="grid grid-cols-1 lg:grid-cols-5 gap-4">
          <div className="lg:col-span-3 apple-card rounded-2xl p-5 space-y-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-[13px] font-semibold text-[var(--text-primary)]">
                <Terminal className="w-4 h-4 text-[var(--accent)]" />
                单文件零依赖采集脚本
              </div>
              <div className="apple-segmented">
                {COLLECTOR_TABS.map((t) => (
                  <button
                    key={t.id}
                    type="button"
                    data-active={activeTab === t.id}
                    onClick={() => setActiveTab(t.id)}
                    className="apple-segmented-item px-2.5 py-1 text-[11px]"
                  >
                    {t.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="relative">
              <pre className="p-3.5 pr-20 rounded-xl bg-[var(--bg-code)] border border-[var(--border)] text-xs text-[var(--text-primary)] overflow-x-auto leading-relaxed">
                <code>{currentTab.cmd}</code>
              </pre>
              <button
                type="button"
                onClick={handleCopy}
                className="apple-btn-secondary absolute right-2 top-1/2 -translate-y-1/2 px-2.5 py-1 text-[11px] inline-flex items-center gap-1"
              >
                {copied ? (
                  <Check className="w-3 h-3 text-[var(--green)]" />
                ) : (
                  <Copy className="w-3 h-3 text-[var(--text-secondary)]" />
                )}
                {copied ? '已复制' : '复制'}
              </button>
            </div>
            <p className="text-xs text-[var(--text-secondary)] leading-relaxed">
              {currentTab.note}
            </p>
          </div>

          <div className="lg:col-span-2 apple-card rounded-2xl p-5 flex flex-col justify-between space-y-4">
            <div className="space-y-2.5">
              <div className="flex items-center gap-2 text-[13px] font-semibold text-[var(--text-primary)]">
                <Shield className="w-4 h-4 text-[var(--green)]" />
                核心分析能力
              </div>
              <ul className="text-xs text-[var(--text-secondary)] space-y-2 leading-relaxed">
                <li>• AD 全局纵览、Tier-0 提权图谱与双快照基线 Diff</li>
                <li>• 跨平台主机进程树、网络外联图与多机稀有度对比</li>
                <li>• 全平台 PE / ELF / Mach-O 二进制签名解析与脚本解混淆</li>
                <li>• 100% 离线本地运行，CSP 严格阻断一切外发网络请求</li>
              </ul>
            </div>
            <div className="text-[11px] text-[var(--text-tertiary)] pt-3 border-t border-[var(--border)]">
              所有文件解析均在浏览器本地完成
            </div>
          </div>
        </div>
      </main>

      <footer className="py-5 text-center text-xs text-[var(--text-tertiary)]">
        BloodDog IR — 仅用于授权的安全评估、资产治理与应急响应调查
      </footer>
    </div>
  );
}
