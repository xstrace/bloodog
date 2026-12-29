import React, { useState } from 'react';
import {
  ArrowDown,
  ArrowUp,
  Download,
  FileText,
  Pin,
  Plus,
  Sparkles,
  Trash2,
} from 'lucide-react';
import type { HostSeverity, MitreTactic, StoryboardItem } from '../types/triage';
import { SeverityBadge } from './uiTheme';

const ALL_TACTICS: MitreTactic[] = [
  '初始访问',
  '命令执行',
  '持久化驻留',
  '权限提升',
  '防御规避',
  '凭证窃取',
  '内网横向',
  '命令控制 (C2)',
  '数据外泄',
];

interface StoryboardViewProps {
  items: StoryboardItem[];
  onUpdateItem: (id: string, patch: Partial<StoryboardItem>) => void;
  onRemoveItem: (id: string) => void;
  onMoveItem: (id: string, dir: -1 | 1) => void;
  onAddManual: (item: Omit<StoryboardItem, 'id' | 'pinnedAt'>) => void;
  onAutoPopulateDemo?: () => void;
}

function escHtml(str: string): string {
  return str
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

export function StoryboardView({
  items,
  onUpdateItem,
  onRemoveItem,
  onMoveItem,
  onAddManual,
  onAutoPopulateDemo,
}: StoryboardViewProps) {
  const [caseTitle, setCaseTitle] = useState('企业内网入侵应急响应与攻击链溯源复盘报告');
  const [analyst, setAnalyst] = useState('安全应急响应团队');
  const [summaryText, setSummaryText] = useState(
    '攻击者经由生产 Web 节点进入内网后植入内存驻留木马与多种持久化机制，随后利用域内凭证横向移动至跳板机并进一步瞄准 AD 域控高权限资产。',
  );

  // Quick manual entry form
  const [adding, setAdding] = useState(false);
  const [newTitle, setNewTitle] = useState('');
  const [newTactic, setNewTactic] = useState<MitreTactic>('初始访问');
  const [newSeverity, setNewSeverity] = useState<HostSeverity>('high');
  const [newHost, setNewHost] = useState('');
  const [newEvidence, setNewEvidence] = useState('');
  const [newNote, setNewNote] = useState('');

  const handleAdd = () => {
    if (!newTitle.trim()) return;
    onAddManual({
      eventTime: new Date().toISOString(),
      sourceModule: 'MANUAL',
      sourceHostOrDomain: newHost.trim() || '人工研判',
      tactic: newTactic,
      severity: newSeverity,
      title: newTitle.trim(),
      evidence: newEvidence.trim(),
      note: newNote.trim(),
    });
    setNewTitle('');
    setNewEvidence('');
    setNewNote('');
    setAdding(false);
  };

  const exportCaseHtml = () => {
    const sevColors: Record<string, string> = {
      critical: '#f43f5e',
      high: '#f97316',
      medium: '#eab308',
      low: '#38bdf8',
    };
    const rows = items
      .map(
        (it, idx) => `
      <div class="step">
        <div class="step-head">
          <span class="num">#${idx + 1}</span>
          <span class="tactic">${escHtml(it.tactic)}</span>
          <span class="sev" style="background:${sevColors[it.severity]}22;color:${sevColors[it.severity]};border-color:${sevColors[it.severity]}55">${escHtml(it.severity.toUpperCase())}</span>
          <span class="src">${escHtml(it.sourceModule)} · ${escHtml(it.sourceHostOrDomain)}</span>
          <span class="ts">${escHtml(it.eventTime.replace('T', ' ').slice(0, 19))}</span>
        </div>
        <h3>${escHtml(it.title)}</h3>
        ${it.note ? `<p class="note"><strong>研判批注：</strong>${escHtml(it.note)}</p>` : ''}
        ${it.evidence ? `<pre>${escHtml(it.evidence)}</pre>` : ''}
      </div>`,
      )
      .join('\n');

    const chainNodes = items
      .map(
        (it, idx) =>
          `<div class="chain-node"><div class="cn-tactic">${idx + 1}. ${escHtml(it.tactic)}</div><div class="cn-title">${escHtml(it.title)}</div><div class="cn-src">${escHtml(it.sourceHostOrDomain)}</div></div>`,
      )
      .join('<div class="arrow">→</div>');

    const html = `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"/>
<title>${escHtml(caseTitle)}</title>
<style>
  body{font-family:"PingFang SC","Microsoft YaHei",system-ui,sans-serif;background:#0a0f1c;color:#e2e8f0;margin:0;padding:32px;line-height:1.6}
  .wrap{max-width:1080px;margin:0 auto}
  h1{margin:0 0 8px;font-size:26px;color:#fff}
  .meta{color:#94a3b8;font-size:13px;margin-bottom:20px}
  .box{background:#11192d;border:1px solid #243350;border-radius:14px;padding:18px 20px;margin-bottom:20px}
  .chain{display:flex;flex-wrap:wrap;align-items:center;gap:10px}
  .chain-node{background:#0b1324;border:1px solid #38bdf866;border-radius:10px;padding:10px 14px;min-width:165px;max-width:220px}
  .cn-tactic{font-size:11px;color:#38bdf8;font-weight:700;margin-bottom:4px}
  .cn-title{font-size:12.5px;font-weight:600;color:#fff}
  .cn-src{font-size:11px;color:#94a3b8;margin-top:4px}
  .arrow{color:#f43f5e;font-weight:700;font-size:18px}
  .step{background:#11192d;border:1px solid #22304a;border-left:4px solid #38bdf8;border-radius:12px;padding:16px 18px;margin-bottom:14px}
  .step-head{display:flex;flex-wrap:wrap;align-items:center;gap:8px;font-size:12px;margin-bottom:8px}
  .num{font-family:monospace;font-weight:700;color:#38bdf8}
  .tactic{background:#06b6d422;color:#67e8f9;padding:2px 8px;border-radius:6px;font-weight:600}
  .sev{padding:2px 8px;border-radius:6px;border:1px solid;font-weight:700;font-size:11px}
  .src{color:#cbd5e1}
  .ts{margin-left:auto;font-family:monospace;color:#94a3b8}
  h3{margin:0 0 8px;font-size:15.5px;color:#fff}
  .note{background:#0c221d;border:1px solid #10b98144;color:#a7f3d0;padding:8px 12px;border-radius:8px;font-size:13px;margin:8px 0}
  pre{background:#070b14;border:1px solid #1e293b;padding:10px 12px;border-radius:8px;font-family:monospace;font-size:12px;color:#cbd5e1;white-space:pre-wrap;word-break:break-all;margin:8px 0 0}
</style></head><body><div class="wrap">
  <h1>${escHtml(caseTitle)}</h1>
  <div class="meta">报告人：${escHtml(analyst)} · 生成时间：${new Date().toISOString().replace('T', ' ').slice(0, 19)} UTC · 关键证据节点：${items.length} 条</div>
  <div class="box"><strong>事件研判摘要：</strong><p style="margin:6px 0 0;color:#cbd5e1">${escHtml(summaryText)}</p></div>
  <div class="box"><strong style="display:block;margin-bottom:12px">攻击杀伤链还原 (Kill Chain)</strong><div class="chain">${chainNodes}</div></div>
  <h2>攻击时间线与原始取证证据 (${items.length})</h2>
  ${rows}
</div></body></html>`;

    const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `bloodog_incident_report_${new Date().toISOString().slice(0, 10)}.html`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const exportMarkdown = () => {
    const lines = [
      `# ${caseTitle}`,
      ``,
      `- **调查人员**：${analyst}`,
      `- **导出时间**：${new Date().toISOString()}`,
      `- **关键证据节点**：${items.length} 条`,
      ``,
      `## 一、事件研判摘要`,
      summaryText,
      ``,
      `## 二、攻击链路与取证时间线`,
      ...items.flatMap((it, i) => [
        `### ${i + 1}. [${it.tactic}] ${it.title}`,
        `- **时间**：\`${it.eventTime}\` | **来源**：${it.sourceModule} (${it.sourceHostOrDomain}) | **级别**：${it.severity}`,
        ...(it.note ? [`- **研判批注**：${it.note}`] : []),
        ...(it.evidence ? ['```text', it.evidence, '```'] : []),
        '',
      ]),
    ];
    const blob = new Blob([lines.join('\n')], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `bloodog_incident_report_${new Date().toISOString().slice(0, 10)}.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="p-6 max-w-[1440px] mx-auto space-y-5">
      {/* Case Metadata Card */}
      <div className="panel-card rounded-2xl p-6 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="flex-1 min-w-[280px] space-y-2">
            <div className="text-xs font-semibold text-cyan-400 flex items-center gap-1.5">
              <Pin className="w-3.5 h-3.5" />
              跨模块案情故事板 & 一键交付复盘报告
            </div>
            <input
              type="text"
              value={caseTitle}
              onChange={(e) => setCaseTitle(e.target.value)}
              className="w-full bg-transparent text-xl font-bold text-white border-b border-slate-800 focus:border-cyan-500 focus:outline-none pb-1"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              onClick={() => setAdding((v) => !v)}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5 text-cyan-400" />
              手动添加线索
            </button>
            <button
              onClick={exportMarkdown}
              disabled={items.length === 0}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 cursor-pointer disabled:opacity-40"
            >
              <FileText className="w-3.5 h-3.5 text-amber-400" />
              导出 Markdown
            </button>
            <button
              onClick={exportCaseHtml}
              disabled={items.length === 0}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs cursor-pointer disabled:opacity-40 shadow-lg shadow-cyan-500/20"
            >
              <Download className="w-4 h-4" />
              导出交付级 HTML 报告
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-4 gap-3 text-xs">
          <div className="space-y-1">
            <label className="text-slate-400">调查人 / 团队</label>
            <input
              type="text"
              value={analyst}
              onChange={(e) => setAnalyst(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-200 focus:outline-none focus:border-cyan-500"
            />
          </div>
          <div className="md:col-span-3 space-y-1">
            <label className="text-slate-400">高层级事件结论摘要（将写入导出报告首页）</label>
            <input
              type="text"
              value={summaryText}
              onChange={(e) => setSummaryText(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-200 focus:outline-none focus:border-cyan-500"
            />
          </div>
        </div>
      </div>

      {/* Optional Manual Entry Form */}
      {adding && (
        <div className="panel-card rounded-2xl p-5 space-y-3 text-xs border-cyan-500/40">
          <div className="font-semibold text-cyan-300">添加人工研判节点</div>
          <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
            <input
              type="text"
              value={newTitle}
              onChange={(e) => setNewTitle(e.target.value)}
              placeholder="线索标题 (如: 通过钓鱼邮件下载恶意载荷)"
              className="md:col-span-2 px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-slate-100"
            />
            <select
              value={newTactic}
              onChange={(e) => setNewTactic(e.target.value as MitreTactic)}
              className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-slate-200"
            >
              {ALL_TACTICS.map((t) => (
                <option key={t} value={t}>{t}</option>
              ))}
            </select>
            <select
              value={newSeverity}
              onChange={(e) => setNewSeverity(e.target.value as HostSeverity)}
              className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-slate-200"
            >
              <option value="critical">严重</option>
              <option value="high">高危</option>
              <option value="medium">中危</option>
              <option value="low">低危</option>
            </select>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <input
              type="text"
              value={newHost}
              onChange={(e) => setNewHost(e.target.value)}
              placeholder="涉及主机/域 (如 web-prod-01)"
              className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-slate-100"
            />
            <input
              type="text"
              value={newEvidence}
              onChange={(e) => setNewEvidence(e.target.value)}
              placeholder="原始日志/证据摘录"
              className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 font-mono text-slate-100"
            />
            <input
              type="text"
              value={newNote}
              onChange={(e) => setNewNote(e.target.value)}
              placeholder="分析师研判批注"
              className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-slate-100"
            />
          </div>
          <div className="flex justify-end gap-2">
            <button onClick={() => setAdding(false)} className="px-3 py-1.5 rounded-lg bg-slate-800 text-slate-300 cursor-pointer">
              取消
            </button>
            <button onClick={handleAdd} className="px-4 py-1.5 rounded-lg bg-cyan-500 text-slate-950 font-semibold cursor-pointer">
              添加到故事板
            </button>
          </div>
        </div>
      )}

      {/* Visual Kill-Chain Storyline Preview */}
      {items.length > 0 && (
        <div className="panel-card rounded-2xl p-5 space-y-3">
          <h3 className="text-sm font-semibold text-white">可视化攻击杀伤链 (Kill-Chain Storyline)</h3>
          <div className="flex items-stretch gap-2 overflow-x-auto pb-2">
            {items.map((it, idx) => (
              <React.Fragment key={it.id}>
                <div className="min-w-[200px] max-w-[230px] shrink-0 rounded-xl bg-slate-900/90 border border-slate-700/80 p-3 flex flex-col justify-between gap-2">
                  <div className="space-y-1">
                    <div className="flex items-center justify-between gap-1 text-[11px]">
                      <span className="font-mono font-bold text-cyan-400">#{idx + 1} {it.tactic}</span>
                      <span className="px-1.5 py-0.2 rounded bg-slate-800 text-slate-400 text-[10px]">
                        {it.sourceModule}
                      </span>
                    </div>
                    <div className="text-xs font-semibold text-slate-100 line-clamp-2 leading-snug">
                      {it.title}
                    </div>
                  </div>
                  <div className="text-[10px] font-mono text-slate-500 truncate">
                    {it.sourceHostOrDomain} · {it.eventTime.replace('T', ' ').slice(5, 16)}
                  </div>
                </div>
                {idx < items.length - 1 && (
                  <div className="flex items-center text-rose-400 font-bold text-lg shrink-0">→</div>
                )}
              </React.Fragment>
            ))}
          </div>
        </div>
      )}

      {/* Editable Storyboard Cards */}
      {items.length === 0 ? (
        <div className="panel-card rounded-2xl p-12 text-center space-y-4">
          <Pin className="w-10 h-10 text-cyan-500/40 mx-auto" />
          <div className="space-y-1.5">
            <h3 className="text-base font-semibold text-white">案情故事板还是空的</h3>
            <p className="text-xs text-slate-400 max-w-md mx-auto">
              在「AD 域安全」或「主机应急取证」的任意告警、进程、持久化项或时间线事件旁点击{' '}
              <strong className="text-cyan-300">「📌 钉到案情线」</strong>，即可跨数据源拼出完整攻击链，一键导出复盘报告。
            </p>
          </div>
          {onAutoPopulateDemo && (
            <button
              onClick={onAutoPopulateDemo}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/35 text-cyan-200 text-xs font-semibold cursor-pointer"
            >
              <Sparkles className="w-4 h-4" />
              自动归集当前已加载证据的典型攻击链
            </button>
          )}
        </div>
      ) : (
        <div className="space-y-3">
          {items.map((it, idx) => (
            <div key={it.id} className="panel-card rounded-2xl p-4 space-y-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="font-mono font-bold text-cyan-400 text-sm">#{idx + 1}</span>
                  <SeverityBadge severity={it.severity} />
                  <select
                    value={it.tactic}
                    onChange={(e) => onUpdateItem(it.id, { tactic: e.target.value as MitreTactic })}
                    className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-cyan-300 font-medium"
                  >
                    {ALL_TACTICS.map((t) => (
                      <option key={t} value={t}>{t}</option>
                    ))}
                  </select>
                  <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-300">
                    {it.sourceModule} · {it.sourceHostOrDomain}
                  </span>
                  <span className="font-mono text-slate-500">
                    {it.eventTime.replace('T', ' ').slice(0, 19)}
                  </span>
                </div>

                <div className="flex items-center gap-1">
                  <button
                    onClick={() => onMoveItem(it.id, -1)}
                    disabled={idx === 0}
                    className="p-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 disabled:opacity-30 cursor-pointer"
                    title="上移"
                  >
                    <ArrowUp className="w-3.5 h-3.5" />
                  </button>
                  <button
                    onClick={() => onMoveItem(it.id, 1)}
                    disabled={idx === items.length - 1}
                    className="p-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 disabled:opacity-30 cursor-pointer"
                    title="下移"
                  >
                    <ArrowDown className="w-3.5 h-3.5" />
                  </button>
                  <button
                    onClick={() => onRemoveItem(it.id)}
                    className="p-1 rounded bg-slate-800 hover:bg-rose-500/20 text-slate-400 hover:text-rose-300 cursor-pointer"
                    title="移除"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>

              <div className="text-sm font-semibold text-white">{it.title}</div>

              {it.evidence && (
                <pre className="p-2.5 rounded-lg bg-[#070b13] border border-slate-800 font-mono text-[11px] text-slate-300 whitespace-pre-wrap break-all">
                  {it.evidence}
                </pre>
              )}

              <input
                type="text"
                value={it.note}
                onChange={(e) => onUpdateItem(it.id, { note: e.target.value })}
                placeholder="在此补充调查员研判批注（例如：确认于 14:20 经上传接口落地 Webshell）..."
                className="w-full px-3 py-2 rounded-lg bg-slate-900/80 border border-slate-800 focus:border-emerald-500/60 text-emerald-200 placeholder:text-slate-500 focus:outline-none"
              />
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
