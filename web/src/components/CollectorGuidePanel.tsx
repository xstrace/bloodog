import React, { useRef, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  Eye,
  FileUp,
  Play,
  ShieldCheck,
  Terminal,
  X,
} from 'lucide-react';
import {
  downloadCollectorScript,
  EMBEDDED_COLLECTORS,
  type CollectorId,
} from '../engine/embeddedCollectors';

interface CollectorGuidePanelProps {
  mode: 'host' | 'ad';
  compact?: boolean;
  onUploadFiles?: (files: FileList) => Promise<void>;
  onLoadDemo?: () => void;
  onClose?: () => void;
}

export function CollectorGuidePanel({
  mode,
  compact = false,
  onUploadFiles,
  onLoadDemo,
  onClose,
}: CollectorGuidePanelProps) {
  const [selectedOs, setSelectedOs] = useState<CollectorId>(mode === 'ad' ? 'ad' : 'linux');
  const [copiedCmd, setCopiedCmd] = useState(false);
  const [copiedScript, setCopiedScript] = useState(false);
  const [previewOpen, setPreviewOpen] = useState(false);
  const [dragging, setDragging] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);

  const spec = EMBEDDED_COLLECTORS[mode === 'ad' ? 'ad' : selectedOs];

  const copyCommand = () => {
    navigator.clipboard?.writeText(spec.runCommand);
    setCopiedCmd(true);
    setTimeout(() => setCopiedCmd(false), 1500);
  };

  const copyFullScript = () => {
    navigator.clipboard?.writeText(spec.content);
    setCopiedScript(true);
    setTimeout(() => setCopiedScript(false), 1500);
  };

  return (
    <div className={`space-y-4 ${compact ? '' : 'p-6 lg:p-8 max-w-4xl mx-auto'}`}>
      <div className="apple-card rounded-2xl p-6 space-y-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <Terminal className="w-4 h-4" style={{ color: 'var(--accent)' }} />
              <h2 className="text-[17px] font-semibold tracking-tight" style={{ color: 'var(--text-primary)' }}>
                {mode === 'host'
                  ? '主机应急取证 — 获取采集脚本并导入证据包'
                  : 'AD 域安全评估 — 获取只读采集器并导入快照'}
              </h2>
            </div>
            <p className="text-[12.5px]" style={{ color: 'var(--text-secondary)' }}>
              采集脚本已直接内置在本页面中，无需提前下载仓库；按需点击下载单个脚本发到目标机器运行，然后把生成的结果文件拖回此页面即可分析。
            </p>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {onLoadDemo && (
              <button
                onClick={onLoadDemo}
                className="apple-btn-secondary inline-flex items-center gap-1.5 px-3.5 py-1.5 text-[12px]"
              >
                <Play className="w-3.5 h-3.5" style={{ color: 'var(--accent)' }} />
                {mode === 'host' ? '加载 3 台主机演练数据' : '加载模拟 AD 域数据'}
              </button>
            )}
            {onClose && (
              <button
                onClick={onClose}
                className="p-1.5 rounded-lg hover:bg-[var(--bg-hover)] cursor-pointer"
                style={{ color: 'var(--text-secondary)' }}
              >
                <X className="w-4 h-4" />
              </button>
            )}
          </div>
        </div>

        {/* OS Switcher when in Host mode */}
        {mode === 'host' && (
          <div className="apple-segmented">
            {(['linux', 'windows', 'macos'] as const).map((os) => (
              <button
                key={os}
                onClick={() => {
                  setSelectedOs(os);
                  setPreviewOpen(false);
                }}
                data-active={selectedOs === os}
                className="apple-segmented-item px-4 py-1.5 text-[12.5px]"
              >
                {EMBEDDED_COLLECTORS[os].platform}
              </button>
            ))}
          </div>
        )}

        {/* 3 Clear Actionable Steps */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3.5">
          {/* Step 1: Download Script */}
          <div
            className="rounded-xl p-4 space-y-3 flex flex-col justify-between"
            style={{ backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }}
          >
            <div className="space-y-1.5">
              <div className="text-[11px] font-mono font-bold" style={{ color: 'var(--accent)' }}>
                STEP 1 · 获取单文件采集器
              </div>
              <div className="text-[14px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                {spec.fileName}
              </div>
              <div className="text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                {spec.requirements} · 约 {spec.sizeKb} KB
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-1.5 pt-1">
              <button
                onClick={() => downloadCollectorScript(spec.id)}
                className="apple-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px]"
              >
                <Download className="w-3.5 h-3.5" />
                直接下载脚本
              </button>
              <button
                onClick={copyFullScript}
                className="apple-btn-secondary inline-flex items-center gap-1 px-2.5 py-1.5 text-[11.5px]"
                title="复制完整脚本内容（适合无法传文件的 SSH 终端直接粘贴）"
              >
                {copiedScript ? <Check className="w-3 h-3" style={{ color: 'var(--green)' }} /> : <Copy className="w-3 h-3" />}
                {copiedScript ? '已复制' : '复制全文'}
              </button>
              <button
                onClick={() => setPreviewOpen((v) => !v)}
                className="p-1.5 rounded-lg hover:bg-[var(--bg-hover)] cursor-pointer"
                style={{ color: 'var(--text-secondary)' }}
                title="预览脚本源码核验只读安全性"
              >
                <Eye className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>

          {/* Step 2: Run Command */}
          <div
            className="md:col-span-2 rounded-xl p-4 space-y-2.5"
            style={{ backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }}
          >
            <div className="flex items-center justify-between gap-2">
              <div className="text-[11px] font-mono font-bold" style={{ color: 'var(--accent)' }}>
                STEP 2 · 在目标机器运行（严格只读，不修改系统配置）
              </div>
              <button
                onClick={copyCommand}
                className="apple-btn-secondary inline-flex items-center gap-1 px-2.5 py-1 text-[11px]"
              >
                {copiedCmd ? <Check className="w-3 h-3" style={{ color: 'var(--green)' }} /> : <Copy className="w-3 h-3" />}
                {copiedCmd ? '已复制命令' : '复制命令'}
              </button>
            </div>
            <pre
              className="p-3 rounded-lg font-mono text-[12px] overflow-x-auto"
              style={{ backgroundColor: 'var(--bg-code)', color: 'var(--text-primary)' }}
            >
              <code>{spec.runCommand}</code>
            </pre>
            {spec.altCommand && (
              <div className="font-mono text-[11px]" style={{ color: 'var(--text-tertiary)' }}>
                {spec.altCommand}
              </div>
            )}
            <div className="flex items-start gap-1.5 text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
              <ShieldCheck className="w-3.5 h-3.5 shrink-0 mt-0.5" style={{ color: 'var(--green)' }} />
              <span>
                {spec.summary} 运行完成后将在当前目录生成 <code className="font-mono">{spec.outputPattern}</code>。
              </span>
            </div>
          </div>
        </div>

        {/* Optional Source Preview */}
        {previewOpen && (
          <div className="space-y-1.5">
            <div className="text-[11.5px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
              脚本源码预览（{spec.fileName} · 前 80 行）
            </div>
            <pre
              className="p-3.5 rounded-xl font-mono text-[11px] overflow-x-auto max-h-60 overflow-y-auto"
              style={{ backgroundColor: 'var(--bg-code)', color: 'var(--text-primary)', border: '1px solid var(--border)' }}
            >
              {spec.content.split('\n').slice(0, 80).join('\n')}
            </pre>
          </div>
        )}

        {/* Step 3: Inline Dropzone (shown in empty state) */}
        {onUploadFiles && !compact && (
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragging(false);
              if (e.dataTransfer.files?.length) onUploadFiles(e.dataTransfer.files);
            }}
            onClick={() => fileRef.current?.click()}
            className="rounded-xl p-7 text-center cursor-pointer transition"
            style={{
              border: `1.5px dashed ${dragging ? 'var(--accent)' : 'var(--border-strong)'}`,
              backgroundColor: dragging ? 'var(--accent-soft)' : 'var(--bg-surface-alt)',
            }}
          >
            <input
              ref={fileRef}
              type="file"
              multiple
              accept=".zip,.json,.gz,.json.gz"
              className="hidden"
              onChange={(e) => {
                if (e.target.files?.length) onUploadFiles(e.target.files);
                e.target.value = '';
              }}
            />
            <div
              className="w-10 h-10 mx-auto mb-2.5 rounded-xl flex items-center justify-center"
              style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }}
            >
              <FileUp className="w-5 h-5" />
            </div>
            <div className="text-[11px] font-mono font-bold mb-1" style={{ color: 'var(--accent)' }}>
              STEP 3 · 导入采集结果开始分析
            </div>
            <div className="text-[14px] font-semibold" style={{ color: 'var(--text-primary)' }}>
              {mode === 'host'
                ? '拖入一个或多个主机取证包 (.zip)，自动开启多机对比'
                : '拖入 AD 域只读采集快照 (.json.gz / .json)'}
            </div>
            <div className="text-[12px] mt-1" style={{ color: 'var(--text-secondary)' }}>
              数据仅在当前浏览器内存中解析，绝不上传至任何服务器
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
