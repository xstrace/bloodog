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
    const sevColors: Record<string, { bg: string; fg: string }> = {
      critical: { bg: '#ff3b301a', fg: '#d70015' },
      high: { bg: '#ff95001f', fg: '#c93400' },
      medium: { bg: '#f59e0b22', fg: '#9a6700' },
      low: { bg: '#007aff1a', fg: '#007aff' },
    };
    const rows = items
      .map((it, idx) => {
        const sc = sevColors[it.severity] || sevColors.low;
        return `
      <div class="step">
        <div class="step-head">
          <span class="num">#${idx + 1}</span>
          <span class="tactic">${escHtml(it.tactic)}</span>
          <span class="sev" style="background:${sc.bg};color:${sc.fg}">${escHtml(it.severity.toUpperCase())}</span>
          <span class="src">${escHtml(it.sourceModule)} · ${escHtml(it.sourceHostOrDomain)}</span>
          <span class="ts">${escHtml(it.eventTime.replace('T', ' ').slice(0, 19))}</span>
        </div>
        <h3>${escHtml(it.title)}</h3>
        ${it.note ? `<p class="note"><strong>研判批注：</strong>${escHtml(it.note)}</p>` : ''}
        ${it.evidence ? `<pre>${escHtml(it.evidence)}</pre>` : ''}
      </div>`;
      })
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
  body{font-family:-apple-system,BlinkMacSystemFont,"SF Pro Text","PingFang SC","Microsoft YaHei",sans-serif;background:#f5f5f7;color:#1d1d1f;margin:0;padding:36px 24px;line-height:1.6}
  .wrap{max-width:1040px;margin:0 auto}
  h1{margin:0 0 8px;font-size:28px;font-weight:700;letter-spacing:-0.02em;color:#1d1d1f}
  .meta{color:#6e6e73;font-size:13px;margin-bottom:24px}
  .box{background:#ffffff;border:1px solid rgba(0,0,0,0.08);border-radius:16px;padding:20px 22px;margin-bottom:20px;box-shadow:0 2px 10px rgba(0,0,0,0.03)}
  .chain{display:flex;flex-wrap:wrap;align-items:center;gap:10px}
  .chain-node{background:#fbfbfd;border:1px solid rgba(0,122,255,0.22);border-radius:12px;padding:12px 14px;min-width:170px;max-width:225px}
  .cn-tactic{font-size:11px;color:#007aff;font-weight:700;margin-bottom:4px}
  .cn-title{font-size:13px;font-weight:600;color:#1d1d1f}
  .cn-src{font-size:11px;color:#86868b;margin-top:4px}
  .arrow{color:#ff3b30;font-weight:700;font-size:18px}
  h2{font-size:18px;font-weight:600;margin:28px 0 14px;color:#1d1d1f}
  .step{background:#ffffff;border:1px solid rgba(0,0,0,0.08);border-left:4px solid #007aff;border-radius:14px;padding:16px 20px;margin-bottom:14px;box-shadow:0 1px 6px rgba(0,0,0,0.03)}
  .step-head{display:flex;flex-wrap:wrap;align-items:center;gap:8px;font-size:12px;margin-bottom:8px}
  .num{font-family:"SF Mono",ui-monospace,monospace;font-weight:700;color:#007aff}
  .tactic{background:rgba(0,122,255,0.1);color:#007aff;padding:2px 9px;border-radius:999px;font-weight:600}
  .sev{padding:2px 9px;border-radius:999px;font-weight:700;font-size:11px}
  .src{color:#6e6e73}
  .ts{margin-left:auto;font-family:"SF Mono",ui-monospace,monospace;color:#86868b}
  h3{margin:0 0 8px;font-size:15.5px;font-weight:600;color:#1d1d1f}
  .note{background:rgba(52,199,89,0.1);border:1px solid rgba(52,199,89,0.25);color:#147a36;padding:8px 12px;border-radius:10px;font-size:13px;margin:8px 0}
  pre{background:#f2f2f7;border:1px solid rgba(0,0,0,0.06);padding:10px 12px;border-radius:10px;font-family:"SF Mono",ui-monospace,monospace;font-size:12px;color:#1d1d1f;white-space:pre-wrap;word-break:break-all;margin:8px 0 0}
</style></head><body><div class="wrap">
  <h1>${escHtml(caseTitle)}</h1>
  <div class="meta">报告人：${escHtml(analyst)} · 生成时间：${new Date().toISOString().replace('T', ' ').slice(0, 19)} UTC · 关键证据节点：${items.length} 条</div>
  <div class="box"><strong>事件研判摘要</strong><p style="margin:6px 0 0;color:#6e6e73">${escHtml(summaryText)}</p></div>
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
    <div className="p-6 lg:p-8 max-w-[1440px] mx-auto space-y-6">
      {/* Case Metadata Card */}
      <div className="apple-card rounded-2xl p-6 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="flex-1 min-w-[280px] space-y-1.5">
            <div
              className="text-[12px] font-semibold flex items-center gap-1.5"
              style={{ color: 'var(--accent)' }}
            >
              <Pin className="w-3.5 h-3.5" />
              跨模块案情故事板 & 一键交付复盘报告
            </div>
            <input
              type="text"
              value={caseTitle}
              onChange={(e) => setCaseTitle(e.target.value)}
              className="w-full bg-transparent text-[22px] font-bold tracking-tight focus:outline-none pb-1"
              style={{
                color: 'var(--text-primary)',
                borderBottom: '1px solid var(--border)',
              }}
            />
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              onClick={() => setAdding((v) => !v)}
              className="apple-btn-secondary inline-flex items-center gap-1.5 px-3.5 py-2 text-[12.5px]"
            >
              <Plus className="w-3.5 h-3.5" style={{ color: 'var(--accent)' }} />
              手动添加线索
            </button>
            <button
              onClick={exportMarkdown}
              disabled={items.length === 0}
              className="apple-btn-secondary inline-flex items-center gap-1.5 px-3.5 py-2 text-[12.5px] disabled:opacity-40"
            >
              <FileText className="w-3.5 h-3.5" style={{ color: 'var(--orange-solid)' }} />
              导出 Markdown
            </button>
            <button
              onClick={exportCaseHtml}
              disabled={items.length === 0}
              className="apple-btn-primary inline-flex items-center gap-1.5 px-4 py-2 text-[12.5px] disabled:opacity-40"
            >
              <Download className="w-4 h-4" />
              导出交付级 HTML 报告
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-4 gap-3.5 text-[12.5px]">
          <div className="space-y-1">
            <label className="font-medium" style={{ color: 'var(--text-secondary)' }}>
              调查人 / 团队
            </label>
            <input
              type="text"
              value={analyst}
              onChange={(e) => setAnalyst(e.target.value)}
              className="apple-input w-full px-3 py-2 text-[13px]"
            />
          </div>
          <div className="md:col-span-3 space-y-1">
            <label className="font-medium" style={{ color: 'var(--text-secondary)' }}>
              高层级事件结论摘要（将写入导出报告首页）
            </label>
            <input
              type="text"
              value={summaryText}
              onChange={(e) => setSummaryText(e.target.value)}
              className="apple-input w-full px-3 py-2 text-[13px]"
            />
          </div>
        </div>
      </div>

      {/* Optional Manual Entry Form */}
      {adding && (
        <div
          className="apple-card rounded-2xl p-5 space-y-3 text-[12.5px]"
          style={{ borderColor: 'var(--accent-border)' }}
        >
          <div className="font-semibold" style={{ color: 'var(--accent)' }}>
            添加人工研判节点
          </div>
          <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
            <input
              type="text"
              value={newTitle}
              onChange={(e) => setNewTitle(e.target.value)}
              placeholder="线索标题 (如: 通过钓鱼邮件下载恶意载荷)"
              className="apple-input md:col-span-2 px-3 py-2"
            />
            <select
              value={newTactic}
              onChange={(e) => setNewTactic(e.target.value as MitreTactic)}
              className="apple-input px-3 py-2"
            >
              {ALL_TACTICS.map((t) => (
                <option key={t} value={t}>
                  {t}
                </option>
              ))}
            </select>
            <select
              value={newSeverity}
              onChange={(e) => setNewSeverity(e.target.value as HostSeverity)}
              className="apple-input px-3 py-2"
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
              className="apple-input px-3 py-2"
            />
            <input
              type="text"
              value={newEvidence}
              onChange={(e) => setNewEvidence(e.target.value)}
              placeholder="原始日志/证据摘录"
              className="apple-input px-3 py-2 font-mono"
            />
            <input
              type="text"
              value={newNote}
              onChange={(e) => setNewNote(e.target.value)}
              placeholder="分析师研判批注"
              className="apple-input px-3 py-2"
            />
          </div>
          <div className="flex justify-end gap-2">
            <button onClick={() => setAdding(false)} className="apple-btn-secondary px-3.5 py-1.5">
              取消
            </button>
            <button onClick={handleAdd} className="apple-btn-primary px-4 py-1.5">
              添加到故事板
            </button>
          </div>
        </div>
      )}

      {/* Visual Kill-Chain Storyline Preview */}
      {items.length > 0 && (
        <div className="apple-card rounded-2xl p-5 space-y-3">
          <h3 className="text-[15px] font-semibold" style={{ color: 'var(--text-primary)' }}>
            可视化攻击杀伤链 (Kill-Chain Storyline)
          </h3>
          <div className="flex items-stretch gap-2.5 overflow-x-auto pb-2">
            {items.map((it, idx) => (
              <React.Fragment key={it.id}>
                <div
                  className="min-w-[205px] max-w-[235px] shrink-0 rounded-xl p-3.5 flex flex-col justify-between gap-2"
                  style={{
                    backgroundColor: 'var(--bg-surface-alt)',
                    border: '1px solid var(--border)',
                  }}
                >
                  <div className="space-y-1">
                    <div className="flex items-center justify-between gap-1 text-[11px]">
                      <span className="font-mono font-bold" style={{ color: 'var(--accent)' }}>
                        #{idx + 1} {it.tactic}
                      </span>
                      <span
                        className="px-1.5 py-0.2 rounded-full text-[10px] font-medium"
                        style={{
                          backgroundColor: 'var(--bg-subtle)',
                          color: 'var(--text-secondary)',
                        }}
                      >
                        {it.sourceModule}
                      </span>
                    </div>
                    <div
                      className="text-[12.5px] font-semibold line-clamp-2 leading-snug"
                      style={{ color: 'var(--text-primary)' }}
                    >
                      {it.title}
                    </div>
                  </div>
                  <div
                    className="text-[10.5px] font-mono truncate"
                    style={{ color: 'var(--text-tertiary)' }}
                  >
                    {it.sourceHostOrDomain} · {it.eventTime.replace('T', ' ').slice(5, 16)}
                  </div>
                </div>
                {idx < items.length - 1 && (
                  <div
                    className="flex items-center font-bold text-lg shrink-0"
                    style={{ color: 'var(--red-solid)' }}
                  >
                    →
                  </div>
                )}
              </React.Fragment>
            ))}
          </div>
        </div>
      )}

      {/* Editable Storyboard Cards */}
      {items.length === 0 ? (
        <div className="apple-card rounded-3xl p-12 text-center space-y-4">
          <Pin className="w-10 h-10 mx-auto opacity-35" style={{ color: 'var(--accent)' }} />
          <div className="space-y-1.5">
            <h3 className="text-[17px] font-semibold" style={{ color: 'var(--text-primary)' }}>
              案情故事板还是空的
            </h3>
            <p
              className="text-[13px] max-w-md mx-auto leading-relaxed"
              style={{ color: 'var(--text-secondary)' }}
            >
              在「AD 域安全」或「主机应急取证」的任意告警、进程、持久化项或时间线事件旁点击{' '}
              <strong style={{ color: 'var(--accent)' }}>「钉到案情线」</strong>
              ，即可跨数据源拼出完整攻击链，一键导出交付级复盘报告。
            </p>
          </div>
          {onAutoPopulateDemo && (
            <button
              onClick={onAutoPopulateDemo}
              className="apple-btn-primary inline-flex items-center gap-1.5 px-4 py-2 text-[13px]"
            >
              <Sparkles className="w-4 h-4" />
              自动归集当前已加载证据的典型攻击链
            </button>
          )}
        </div>
      ) : (
        <div className="space-y-3">
          {items.map((it, idx) => (
            <div key={it.id} className="apple-card rounded-2xl p-5 space-y-3 text-[12.5px]">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="font-mono font-bold text-[14px]" style={{ color: 'var(--accent)' }}>
                    #{idx + 1}
                  </span>
                  <SeverityBadge severity={it.severity} />
                  <select
                    value={it.tactic}
                    onChange={(e) => onUpdateItem(it.id, { tactic: e.target.value as MitreTactic })}
                    className="apple-input px-2.5 py-0.5 text-[12px] font-medium"
                  >
                    {ALL_TACTICS.map((t) => (
                      <option key={t} value={t}>
                        {t}
                      </option>
                    ))}
                  </select>
                  <span
                    className="px-2.5 py-0.5 rounded-full text-[11px] font-medium"
                    style={{
                      backgroundColor: 'var(--bg-subtle)',
                      color: 'var(--text-secondary)',
                    }}
                  >
                    {it.sourceModule} · {it.sourceHostOrDomain}
                  </span>
                  <span className="font-mono text-[11.5px]" style={{ color: 'var(--text-tertiary)' }}>
                    {it.eventTime.replace('T', ' ').slice(0, 19)}
                  </span>
                </div>

                <div className="flex items-center gap-1">
                  <button
                    onClick={() => onMoveItem(it.id, -1)}
                    disabled={idx === 0}
                    className="p-1.5 rounded-lg hover:bg-[var(--bg-hover)] disabled:opacity-30 cursor-pointer"
                    style={{ color: 'var(--text-secondary)' }}
                    title="上移"
                  >
                    <ArrowUp className="w-3.5 h-3.5" />
                  </button>
                  <button
                    onClick={() => onMoveItem(it.id, 1)}
                    disabled={idx === items.length - 1}
                    className="p-1.5 rounded-lg hover:bg-[var(--bg-hover)] disabled:opacity-30 cursor-pointer"
                    style={{ color: 'var(--text-secondary)' }}
                    title="下移"
                  >
                    <ArrowDown className="w-3.5 h-3.5" />
                  </button>
                  <button
                    onClick={() => onRemoveItem(it.id)}
                    className="p-1.5 rounded-lg hover:bg-[var(--red-soft)] cursor-pointer"
                    style={{ color: 'var(--text-tertiary)' }}
                    title="移除"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>

              <div className="text-[15px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                {it.title}
              </div>

              {it.evidence && (
                <pre
                  className="p-3 rounded-xl font-mono text-[11.5px] whitespace-pre-wrap break-all"
                  style={{
                    backgroundColor: 'var(--bg-code)',
                    color: 'var(--text-primary)',
                    border: '1px solid var(--border-subtle)',
                  }}
                >
                  {it.evidence}
                </pre>
              )}

              <input
                type="text"
                value={it.note}
                onChange={(e) => onUpdateItem(it.id, { note: e.target.value })}
                placeholder="在此补充调查员研判批注（例如：确认于 14:20 经上传接口落地 Webshell）..."
                className="apple-input w-full px-3.5 py-2 text-[12.5px]"
                style={{ color: 'var(--green)' }}
              />
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
