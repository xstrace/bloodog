import React, { useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Code2,
  Copy,
  Crosshair,
  Eraser,
  KeyRound,
  Lock,
  Mail,
  Sparkles,
  Terminal,
  Wand2,
} from 'lucide-react';
import {
  analyzeTextDeep,
  applyManualTransform,
  MAX_TEXT_ANALYSIS_CHARS,
  TEXT_DEMO_SAMPLES,
  xorBruteforceText,
  type ManualTransformOp,
  type TextAnalysisResult,
} from '../engine/textAnalyzer';
import type { XorCandidate } from '../engine/artifactAnalyzer';
import { LoadingProgressOverlay } from './LoadingProgressOverlay';
import { SeverityBadge } from './uiTheme';

interface TextAnalyzerViewProps {
  onHuntIoc: (ioc: string) => void;
}

const MANUAL_OPS: Array<{ op: ManualTransformOp; label: string }> = [
  { op: 'b64_utf8', label: 'Base64 → UTF-8' },
  { op: 'b64_utf16le', label: 'Base64 UTF-16LE' },
  { op: 'b64_gzip', label: 'Base64 + Gzip' },
  { op: 'b64_deflate', label: 'Base64 + Deflate' },
  { op: 'b64_zlib', label: 'Base64 + Zlib' },
  { op: 'url_decode', label: 'URL 解码' },
  { op: 'hex_decode', label: 'Hex → 文本' },
  { op: 'html_decode', label: 'HTML 实体' },
  { op: 'unicode_unescape', label: '\\u / \\x 还原' },
  { op: 'rot13', label: 'ROT13' },
  { op: 'reverse', label: '字符串反转' },
  { op: 'pretty_json', label: 'JSON 格式化' },
];

export function TextAnalyzerView({ onHuntIoc }: TextAnalyzerViewProps) {
  const [input, setInput] = useState('');
  const [result, setResult] = useState<TextAnalysisResult | null>(null);
  const [manualOutput, setManualOutput] = useState<{ op: string; text: string; error?: string } | null>(null);
  const [xorCandidates, setXorCandidates] = useState<XorCandidate[] | null>(null);
  const [defangCopy, setDefangCopy] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [analyzing, setAnalyzing] = useState(false);
  const [sizeAlert, setSizeAlert] = useState<string | null>(null);
  const [autoAnalyzeOnPaste, setAutoAnalyzeOnPaste] = useState(true);
  const textareaRef = useRef<HTMLTextAreaElement>(null);

  const runAnalysis = async (text: string, label = '文本与命令研判') => {
    setSizeAlert(null);
    if (!text.trim()) {
      setResult(null);
      return;
    }
    if (text.length > MAX_TEXT_ANALYSIS_CHARS) {
      const mb = (text.length / (1024 * 1024)).toFixed(2);
      setSizeAlert(
        `粘贴文本过长（${mb} MB，共 ${text.length.toLocaleString()} 字符），超过浏览器实时文本分析上限 (2 MB)，已拦截以防止页面卡死。建议截取关键日志片段，或保存为文件后切到「文件分析」模块处理。`,
      );
      return;
    }
    setManualOutput(null);
    setXorCandidates(null);
    if (text.length > 60_000) {
      setAnalyzing(true);
      await new Promise((r) => setTimeout(r, 25));
    }
    try {
      setResult(analyzeTextDeep(text, label));
    } finally {
      setAnalyzing(false);
    }
  };

  const handleLoadSample = (sample: (typeof TEXT_DEMO_SAMPLES)[number]) => {
    setInput(sample.text);
    runAnalysis(sample.text, sample.label);
  };

  const handleManualOp = (op: ManualTransformOp, label: string) => {
    const source = manualOutput?.text || result?.finalText || input;
    const res = applyManualTransform(source, op);
    if (res.ok) {
      setManualOutput({ op: label, text: res.output });
    } else {
      setManualOutput({ op: label, text: '', error: res.error });
    }
  };

  const copy = (id: string, val: string) => {
    const out = defangCopy
      ? val.replace(/^http/gi, 'hxxp').replace(/\./g, '[.]')
      : val;
    navigator.clipboard?.writeText(out);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1400);
  };

  const stats = useMemo(() => {
    const lines = input ? input.split(/\r?\n/).length : 0;
    return { chars: input.length, lines };
  }, [input]);

  const verdictStyle = (v: TextAnalysisResult['verdict']): React.CSSProperties => {
    if (v === 'malicious') return { backgroundColor: 'var(--red-soft)', color: 'var(--red)' };
    if (v === 'suspicious') return { backgroundColor: 'var(--orange-soft)', color: 'var(--orange)' };
    if (v === 'caution') return { backgroundColor: 'var(--amber-soft)', color: 'var(--amber)' };
    return { backgroundColor: 'var(--green-soft)', color: 'var(--green)' };
  };

  const isEmptyCenter = !result && !manualOutput && !xorCandidates;

  return (
    <div className="min-h-screen flex flex-col">
      {/* Sticky Quick Bar once results are present (zero scroll-back needed!) */}
      {result && (
        <div className="sticky top-0 z-20 apple-glass-bar px-6 py-2.5 flex flex-wrap items-center justify-between gap-2.5">
          <div className="flex items-center gap-2 flex-wrap">
            <span
              className="px-2.5 py-0.5 rounded-full text-[11.5px] font-semibold"
              style={verdictStyle(result.verdict)}
            >
              {result.verdictLabel} · {result.riskScore}/100
            </span>
            <span
              className="px-2 py-0.5 rounded-full text-[11px] font-mono font-semibold"
              style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }}
            >
              {result.detectedKind}
            </span>
            {result.layers.length > 0 && (
              <span
                className="px-2 py-0.5 rounded-full text-[11px] font-semibold"
                style={{ backgroundColor: 'var(--purple-soft)', color: 'var(--purple)' }}
              >
                已剥离 {result.layers.length} 层
              </span>
            )}
          </div>
          <div className="flex items-center gap-2">
            <button
              onClick={() => copy('sticky_final', result.finalText)}
              className="apple-btn-secondary inline-flex items-center gap-1.5 px-3 py-1 text-[11.5px]"
            >
              {copiedId === 'sticky_final' ? <Check className="w-3.5 h-3.5" style={{ color: 'var(--green)' }} /> : <Copy className="w-3.5 h-3.5" />}
              复制还原文本
            </button>
            <button
              onClick={() => {
                window.scrollTo({ top: 0, behavior: 'smooth' });
                setTimeout(() => {
                  textareaRef.current?.focus();
                  textareaRef.current?.select();
                }, 150);
              }}
              className="apple-btn-primary inline-flex items-center gap-1.5 px-3 py-1 text-[11.5px]"
            >
              <Wand2 className="w-3.5 h-3.5" />
              粘贴新载荷
            </button>
          </div>
        </div>
      )}

      <div
        className={
          isEmptyCenter
            ? 'flex-1 flex items-center justify-center p-6 lg:p-8'
            : 'p-6 lg:p-7 max-w-[1440px] w-full mx-auto space-y-5'
        }
      >
        <div className={isEmptyCenter ? 'w-full max-w-4xl space-y-5' : 'space-y-5'}>
      {/* Input Studio Card */}
      <div className={`apple-card rounded-2xl ${isEmptyCenter ? 'p-6 lg:p-7' : 'p-5'} space-y-4`}>
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          <div className="flex items-center gap-2.5 flex-wrap">
            <h1
              className="text-[18px] font-semibold tracking-tight flex items-center gap-2"
              style={{ color: 'var(--text-primary)' }}
            >
              <Terminal className="w-4.5 h-4.5" style={{ color: 'var(--accent)' }} />
              文本与命令深度分析
            </h1>
            <span
              className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[11px] font-medium"
              style={{ backgroundColor: 'var(--green-soft)', color: 'var(--green)' }}
            >
              <Lock className="w-3 h-3" />
              纯浏览器离线运算
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-1.5 text-[11.5px]">
            <span style={{ color: 'var(--text-tertiary)' }}>快速样例：</span>
            {TEXT_DEMO_SAMPLES.map((s) => (
              <button
                key={s.id}
                onClick={() => handleLoadSample(s)}
                className="apple-btn-secondary px-2.5 py-1 text-[11.5px]"
              >
                {s.label}
              </button>
            ))}
          </div>
        </div>

        <textarea
          ref={textareaRef}
          rows={isEmptyCenter ? 10 : 6}
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onPaste={(e) => {
            if (!autoAnalyzeOnPaste) return;
            const pasted = e.clipboardData?.getData('text') || '';
            if (pasted.trim().length >= 8 && (!input.trim() || e.currentTarget.selectionEnd - e.currentTarget.selectionStart === input.length)) {
              e.preventDefault();
              setInput(pasted);
              runAnalysis(pasted);
            }
          }}
          onKeyDown={(e) => {
            if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
              e.preventDefault();
              runAnalysis(input);
            }
          }}
          placeholder="直接粘贴任意混淆 PowerShell / Bash / CMD / Python / JS / PHP 载荷、HTTP 攻击请求、原始邮件头、JWT 令牌或海量告警日志（支持粘贴后立即自动分析，或按 ⌘/Ctrl + Enter）..."
          className="apple-input w-full p-4 font-mono text-[13px] leading-relaxed"
        />

        <div className="flex flex-wrap items-center justify-between gap-2.5">
          <div className="flex items-center gap-3 flex-wrap">
            <span className="text-[11.5px] font-mono" style={{ color: 'var(--text-tertiary)' }}>
              {stats.chars} 字符 · {stats.lines} 行
            </span>
            <label
              className="inline-flex items-center gap-1.5 text-[11.5px] cursor-pointer select-none"
              style={{ color: 'var(--text-secondary)' }}
            >
              <input
                type="checkbox"
                checked={autoAnalyzeOnPaste}
                onChange={(e) => setAutoAnalyzeOnPaste(e.target.checked)}
                className="accent-[var(--accent)] cursor-pointer"
              />
              粘贴即自动分析
            </label>
          </div>

          <div className="flex items-center gap-2">
            {input && (
              <button
                onClick={() => {
                  setInput('');
                  setResult(null);
                  setManualOutput(null);
                  setXorCandidates(null);
                }}
                className="apple-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px]"
              >
                <Eraser className="w-3.5 h-3.5" />
                清空
              </button>
            )}
            <button
              onClick={() => runAnalysis(input)}
              disabled={!input.trim()}
              className="apple-btn-primary inline-flex items-center gap-1.5 px-4 py-1.5 text-[12.5px] disabled:opacity-40"
            >
              <Wand2 className="w-3.5 h-3.5" />
              自动解混淆与威胁研判
            </button>
          </div>
        </div>

        {sizeAlert && (
          <div
            className="rounded-xl px-4 py-3 text-[12.5px] flex items-start justify-between gap-3"
            style={{
              backgroundColor: 'var(--red-soft)',
              color: 'var(--red)',
              border: '1px solid var(--red-border)',
            }}
          >
            <div className="flex items-start gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{sizeAlert}</span>
            </div>
            <button
              onClick={() => setSizeAlert(null)}
              className="text-[11.5px] font-semibold underline shrink-0 cursor-pointer"
            >
              关闭
            </button>
          </div>
        )}

        {/* Interactive CyberChef-Style Manual Decode Strip */}
        <div
          className="pt-3 flex flex-wrap items-center gap-1.5"
          style={{ borderTop: '1px solid var(--border-subtle)' }}
        >
          <span className="text-[11px] font-medium mr-1" style={{ color: 'var(--text-tertiary)' }}>
            手动单步转换：
          </span>
          {MANUAL_OPS.map((item) => (
            <button
              key={item.op}
              onClick={() => handleManualOp(item.op, item.label)}
              disabled={!input.trim()}
              className="px-2.5 py-1 rounded-lg text-[11px] font-medium transition cursor-pointer disabled:opacity-40 hover:bg-[var(--bg-hover)]"
              style={{
                backgroundColor: 'var(--bg-subtle)',
                color: 'var(--text-primary)',
                border: '1px solid var(--border)',
              }}
            >
              {item.label}
            </button>
          ))}
          <button
            onClick={() => setXorCandidates(xorBruteforceText(input))}
            disabled={!input.trim()}
            className="px-2.5 py-1 rounded-lg text-[11px] font-semibold transition cursor-pointer disabled:opacity-40"
            style={{
              backgroundColor: 'var(--purple-soft)',
              color: 'var(--purple)',
              border: '1px solid var(--purple-border)',
            }}
          >
            单字节 XOR 爆破 (0x01–0xFF)
          </button>
        </div>

        {/* Manual Transform Result Box */}
        {manualOutput && (
          <div
            className="rounded-xl p-3.5 space-y-2 text-[12px]"
            style={{
              backgroundColor: manualOutput.error ? 'var(--red-soft)' : 'var(--accent-soft)',
              border: `1px solid ${manualOutput.error ? 'var(--red-border)' : 'var(--accent-border)'}`,
            }}
          >
            <div className="flex items-center justify-between gap-2">
              <span
                className="font-semibold"
                style={{ color: manualOutput.error ? 'var(--red)' : 'var(--accent)' }}
              >
                手动转换结果：{manualOutput.op}
              </span>
              {manualOutput.text && (
                <div className="flex items-center gap-2">
                  <button
                    onClick={() => {
                      setInput(manualOutput.text);
                      runAnalysis(manualOutput.text, `转换结果 (${manualOutput.op})`);
                    }}
                    className="text-[11.5px] font-medium hover:underline cursor-pointer"
                    style={{ color: 'var(--accent)' }}
                  >
                    回填为输入继续剥离 →
                  </button>
                  <button
                    onClick={() => copy('manual_out', manualOutput.text)}
                    className="apple-btn-secondary px-2 py-0.5 text-[11px]"
                  >
                    {copiedId === 'manual_out' ? '已复制' : '复制'}
                  </button>
                </div>
              )}
            </div>
            {manualOutput.error ? (
              <div style={{ color: 'var(--red)' }}>{manualOutput.error}</div>
            ) : (
              <pre
                className="p-3 rounded-lg font-mono text-[12px] whitespace-pre-wrap break-all max-h-56 overflow-y-auto"
                style={{ backgroundColor: 'var(--bg-surface)', color: 'var(--text-primary)' }}
              >
                {manualOutput.text}
              </pre>
            )}
          </div>
        )}

        {/* XOR Bruteforce Result Box */}
        {xorCandidates && (
          <div
            className="rounded-xl p-3.5 space-y-2 text-[12px]"
            style={{
              backgroundColor: 'var(--bg-surface-alt)',
              border: '1px solid var(--purple-border)',
            }}
          >
            <div className="font-semibold" style={{ color: 'var(--purple)' }}>
              单字节 XOR 密钥爆破结果 (Top {xorCandidates.length})
            </div>
            {xorCandidates.length === 0 ? (
              <div style={{ color: 'var(--text-tertiary)' }}>未命中高可读性单字节 XOR 明文候选。</div>
            ) : (
              <div className="space-y-1.5">
                {xorCandidates.map((c) => (
                  <div
                    key={c.keyHex}
                    className="p-2.5 rounded-lg flex flex-col gap-1"
                    style={{ backgroundColor: 'var(--bg-surface)', border: '1px solid var(--border)' }}
                  >
                    <div className="flex items-center gap-2">
                      <span
                        className="px-2 py-0.5 rounded-full font-mono text-[11px] font-bold"
                        style={{ backgroundColor: 'var(--purple-soft)', color: 'var(--purple)' }}
                      >
                        Key {c.keyHex}
                      </span>
                      <span style={{ color: 'var(--text-secondary)' }}>得分 {c.score}</span>
                      {c.matchedKeywords.map((kw) => (
                        <span
                          key={kw}
                          className="px-1.5 py-0.5 rounded font-mono text-[10.5px]"
                          style={{ backgroundColor: 'var(--red-soft)', color: 'var(--red)' }}
                        >
                          {kw}
                        </span>
                      ))}
                    </div>
                    <div className="font-mono text-[11.5px] break-all" style={{ color: 'var(--text-primary)' }}>
                      {c.preview}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Analysis Results */}
      {result && (
        <>
          {/* Summary Bar */}
          <div className="apple-card rounded-2xl p-5 flex flex-wrap items-center justify-between gap-4">
            <div className="space-y-1.5">
              <div className="flex items-center gap-2 flex-wrap">
                <span
                  className="px-2.5 py-0.5 rounded-full text-[12px] font-semibold"
                  style={verdictStyle(result.verdict)}
                >
                  {result.verdictLabel} · 风险指数 {result.riskScore}/100
                </span>
                <span
                  className="px-2.5 py-0.5 rounded-full text-[11.5px] font-medium"
                  style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }}
                >
                  {result.detectedKind}
                </span>
                {result.layers.length > 0 && (
                  <span
                    className="px-2.5 py-0.5 rounded-full text-[11.5px] font-semibold"
                    style={{ backgroundColor: 'var(--purple-soft)', color: 'var(--purple)' }}
                  >
                    已自动剥离 {result.layers.length} 层混淆
                  </span>
                )}
              </div>
              <div className="text-[12px] font-mono" style={{ color: 'var(--text-secondary)' }}>
                {result.byteLength} Bytes · 熵值 {result.entropy}/8.00 · SHA-256: {result.hashes.sha256.slice(0, 24)}…
              </div>
            </div>

            <div className="flex items-center gap-2">
              <button
                onClick={() => copy('sha256', result.hashes.sha256)}
                className="apple-btn-secondary px-3 py-1.5 text-[12px] inline-flex items-center gap-1"
              >
                {copiedId === 'sha256' ? (
                  <Check className="w-3.5 h-3.5" style={{ color: 'var(--green)' }} />
                ) : (
                  <Copy className="w-3.5 h-3.5" />
                )}
                复制 SHA-256
              </button>
              <button
                onClick={() => copy('final_txt', result.finalText)}
                className="apple-btn-primary px-3 py-1.5 text-[12px] inline-flex items-center gap-1"
              >
                <Copy className="w-3.5 h-3.5" />
                {copiedId === 'final_txt' ? '已复制明文' : '复制最终还原文本'}
              </button>
            </div>
          </div>

          {/* Multi-layer De-obfuscation Waterfall */}
          {result.layers.length > 0 && (
            <div className="apple-card rounded-2xl p-5 space-y-3.5">
              <h2
                className="text-[15px] font-semibold flex items-center gap-2"
                style={{ color: 'var(--text-primary)' }}
              >
                <Sparkles className="w-4 h-4" style={{ color: 'var(--purple)' }} />
                多层自动化解混淆还原链路 ({result.layers.length} 层)
              </h2>
              <div className="space-y-2.5">
                {result.layers.map((layer, idx) => {
                  const isLast = idx === result.layers.length - 1;
                  return (
                    <div
                      key={layer.step}
                      className="rounded-xl p-3.5 space-y-2"
                      style={
                        isLast
                          ? { backgroundColor: 'var(--green-soft)', border: '1px solid var(--green-border)' }
                          : { backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }
                      }
                    >
                      <div className="flex items-center justify-between gap-2 flex-wrap text-[12px]">
                        <div className="flex items-center gap-2">
                          <span
                            className="px-2 py-0.5 rounded-full font-mono text-[11px] font-bold"
                            style={
                              isLast
                                ? { backgroundColor: 'var(--green-solid)', color: '#fff' }
                                : { backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }
                            }
                          >
                            Layer {layer.step}
                          </span>
                          <span className="font-semibold" style={{ color: 'var(--text-primary)' }}>
                            {layer.technique}
                          </span>
                          <span style={{ color: 'var(--text-secondary)' }}>— {layer.description}</span>
                        </div>
                        <button
                          onClick={() => copy(`l_${layer.step}`, layer.output)}
                          className="text-[11.5px] font-medium hover:underline cursor-pointer"
                          style={{ color: 'var(--accent)' }}
                        >
                          {copiedId === `l_${layer.step}` ? '已复制' : '复制此层'}
                        </button>
                      </div>
                      <pre
                        className="p-3 rounded-lg font-mono text-[12px] whitespace-pre-wrap break-all max-h-56 overflow-y-auto"
                        style={{
                          backgroundColor: 'var(--bg-surface)',
                          color: 'var(--text-primary)',
                          border: '1px solid var(--border)',
                        }}
                      >
                        {layer.output}
                      </pre>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {/* Structured Auto-Recognizers: Email Header Trace & JWT Decoder */}
          {result.emailHeaderTrace && (
            <div className="apple-card rounded-2xl p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2
                  className="text-[15px] font-semibold flex items-center gap-2"
                  style={{ color: 'var(--text-primary)' }}
                >
                  <Mail className="w-4 h-4" style={{ color: 'var(--accent)' }} />
                  SMTP 邮件头认证与路由跃点解析
                </h2>
                <div className="flex items-center gap-1.5 text-[11.5px] font-mono font-semibold">
                  {(['spf', 'dkim', 'dmarc'] as const).map((k) => {
                    const val = result.emailHeaderTrace?.[k];
                    if (!val) return null;
                    const pass = val === 'PASS';
                    return (
                      <span
                        key={k}
                        className="px-2.5 py-0.5 rounded-full"
                        style={{
                          backgroundColor: pass ? 'var(--green-soft)' : 'var(--red-soft)',
                          color: pass ? 'var(--green)' : 'var(--red)',
                        }}
                      >
                        {k.toUpperCase()}: {val}
                      </span>
                    );
                  })}
                </div>
              </div>

              {result.emailHeaderTrace.spoofingWarnings.length > 0 && (
                <div
                  className="p-3.5 rounded-xl space-y-1 text-[12.5px]"
                  style={{
                    backgroundColor: 'var(--red-soft)',
                    color: 'var(--red)',
                    border: '1px solid var(--red-border)',
                  }}
                >
                  {result.emailHeaderTrace.spoofingWarnings.map((w, i) => (
                    <div key={i}>• {w}</div>
                  ))}
                </div>
              )}

              <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5 text-[12.5px]">
                {[
                  ['主题 (Subject)', result.emailHeaderTrace.subject],
                  ['发件人 (From)', result.emailHeaderTrace.from],
                  ['退信路径 (Return-Path)', result.emailHeaderTrace.returnPath],
                  ['回复地址 (Reply-To)', result.emailHeaderTrace.replyTo],
                  ['收件人 (To)', result.emailHeaderTrace.to],
                  ['发送时间 (Date)', result.emailHeaderTrace.date],
                ]
                  .filter(([, v]) => Boolean(v))
                  .map(([k, v]) => (
                    <div
                      key={k}
                      className="p-2.5 rounded-xl"
                      style={{ backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }}
                    >
                      <div className="text-[11px]" style={{ color: 'var(--text-tertiary)' }}>
                        {k}
                      </div>
                      <div className="font-mono font-medium break-all mt-0.5" style={{ color: 'var(--text-primary)' }}>
                        {v}
                      </div>
                    </div>
                  ))}
              </div>

              {result.emailHeaderTrace.hops.length > 0 && (
                <div className="space-y-1.5 text-[12px]">
                  <div className="font-semibold" style={{ color: 'var(--text-secondary)' }}>
                    邮件路由跃点 (源头 → 收件服务器)
                  </div>
                  {result.emailHeaderTrace.hops.map((h) => (
                    <div
                      key={h.index}
                      className="p-2.5 rounded-lg font-mono flex flex-wrap items-center gap-2"
                      style={{ backgroundColor: 'var(--bg-code)', color: 'var(--text-primary)' }}
                    >
                      <span style={{ color: 'var(--accent)' }}>#{h.index}</span>
                      <span>{h.fromHost}</span>
                      <span style={{ color: 'var(--text-tertiary)' }}>→</span>
                      <span>{h.byHost}</span>
                      {h.ip !== '—' && (
                        <button
                          onClick={() => onHuntIoc(h.ip)}
                          className="ml-auto px-2 py-0.5 rounded-full text-[11px] font-semibold cursor-pointer"
                          style={{ backgroundColor: 'var(--orange-soft)', color: 'var(--orange)' }}
                        >
                          IP: {h.ip} (反查)
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {result.jwts.length > 0 && (
            <div className="apple-card rounded-2xl p-5 space-y-3">
              <h2
                className="text-[15px] font-semibold flex items-center gap-2"
                style={{ color: 'var(--text-primary)' }}
              >
                <KeyRound className="w-4 h-4" style={{ color: 'var(--orange-solid)' }} />
                自动检出 JWT 认证令牌 ({result.jwts.length})
              </h2>
              {result.jwts.map((jwt, idx) => (
                <div
                  key={idx}
                  className="rounded-xl p-4 space-y-2.5"
                  style={{ backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }}
                >
                  <div className="flex items-center gap-2 flex-wrap text-[12px]">
                    <span
                      className="px-2.5 py-0.5 rounded-full font-mono font-bold"
                      style={{
                        backgroundColor: jwt.algorithm.toLowerCase() === 'none' ? 'var(--red-soft)' : 'var(--accent-soft)',
                        color: jwt.algorithm.toLowerCase() === 'none' ? 'var(--red)' : 'var(--accent)',
                      }}
                    >
                      alg: {jwt.algorithm}
                    </span>
                    {jwt.issuedAt && <span style={{ color: 'var(--text-secondary)' }}>签发: {jwt.issuedAt}</span>}
                    {jwt.expiresAt && <span style={{ color: 'var(--text-secondary)' }}>过期: {jwt.expiresAt}</span>}
                  </div>
                  {jwt.warnings.map((w, i) => (
                    <div key={i} className="text-[12px] font-medium" style={{ color: 'var(--red)' }}>
                      • {w}
                    </div>
                  ))}
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    <pre
                      className="p-3 rounded-lg font-mono text-[11.5px] overflow-x-auto"
                      style={{ backgroundColor: 'var(--bg-code)', color: 'var(--text-primary)' }}
                    >
                      {JSON.stringify(jwt.header, null, 2)}
                    </pre>
                    <pre
                      className="p-3 rounded-lg font-mono text-[11.5px] overflow-x-auto"
                      style={{ backgroundColor: 'var(--bg-code)', color: 'var(--text-primary)' }}
                    >
                      {JSON.stringify(jwt.payload, null, 2)}
                    </pre>
                  </div>
                </div>
              ))}
            </div>
          )}

          {/* Main 2-Col: Threat Findings + Extended IOCs */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
            <div className="lg:col-span-2 apple-card rounded-2xl p-5 space-y-3.5">
              <h2
                className="text-[15px] font-semibold flex items-center gap-2"
                style={{ color: 'var(--text-primary)' }}
              >
                <AlertTriangle className="w-4 h-4" style={{ color: 'var(--red-solid)' }} />
                威胁规则命中明细 ({result.findings.length})
              </h2>
              {result.findings.length === 0 ? (
                <div
                  className="p-6 rounded-xl text-center text-[13px] font-medium"
                  style={{ backgroundColor: 'var(--green-soft)', color: 'var(--green)' }}
                >
                  未命中高危命令、Web 攻击、凭证窃取、持久化或凭据泄露特征。
                </div>
              ) : (
                <div className="space-y-2.5">
                  {result.findings.map((f) => (
                    <div
                      key={f.id}
                      className="rounded-xl p-3.5 space-y-2"
                      style={{ backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }}
                    >
                      <div className="flex items-center gap-2 flex-wrap">
                        <SeverityBadge severity={f.severity} />
                        <span
                          className="px-2 py-0.5 rounded-full text-[11px] font-medium"
                          style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }}
                        >
                          {f.category}
                        </span>
                        {f.mitre && (
                          <span
                            className="px-2 py-0.5 rounded-full text-[10.5px] font-mono font-semibold"
                            style={{ backgroundColor: 'var(--indigo-soft)', color: 'var(--indigo)' }}
                          >
                            {f.mitre}
                          </span>
                        )}
                        <span className="text-[13.5px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                          {f.title}
                        </span>
                      </div>
                      <div
                        className="p-2.5 rounded-lg font-mono text-[11.5px] break-all"
                        style={{ backgroundColor: 'var(--bg-code)', color: 'var(--text-secondary)' }}
                      >
                        {f.evidence}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Extended IOCs */}
            <div className="apple-card rounded-2xl p-5 space-y-3.5">
              <div className="flex items-center justify-between gap-2">
                <h2
                  className="text-[15px] font-semibold flex items-center gap-2"
                  style={{ color: 'var(--text-primary)' }}
                >
                  <Crosshair className="w-4 h-4" style={{ color: 'var(--orange-solid)' }} />
                  全量 IOC 提取
                </h2>
                <label className="inline-flex items-center gap-1.5 text-[11px] cursor-pointer" style={{ color: 'var(--text-secondary)' }}>
                  <input
                    type="checkbox"
                    checked={defangCopy}
                    onChange={(e) => setDefangCopy(e.target.checked)}
                    style={{ accentColor: 'var(--accent)' }}
                  />
                  复制时自动脱敏 [.]
                </label>
              </div>

              {[
                { label: '公网 IP', list: result.iocs.publicIps, bg: 'var(--red-soft)', fg: 'var(--red)' },
                { label: 'URL', list: result.iocs.urls, bg: 'var(--orange-soft)', fg: 'var(--orange)' },
                { label: '域名', list: result.iocs.domains, bg: 'var(--amber-soft)', fg: 'var(--amber)' },
                { label: '内网 IP', list: result.iocs.privateIps, bg: 'var(--accent-soft)', fg: 'var(--accent)' },
                { label: '邮箱地址', list: result.iocs.emails, bg: 'var(--teal-soft)', fg: 'var(--teal)' },
                { label: 'CVE 编号', list: result.iocs.cves, bg: 'var(--red-soft)', fg: 'var(--red)' },
                { label: '文件哈希', list: result.iocs.hashes, bg: 'var(--purple-soft)', fg: 'var(--purple)' },
                { label: '注册表路径', list: result.iocs.registryKeys, bg: 'var(--indigo-soft)', fg: 'var(--indigo)' },
                { label: '文件路径', list: result.iocs.filePaths, bg: 'var(--bg-subtle)', fg: 'var(--text-primary)' },
                { label: '加密钱包地址', list: result.iocs.cryptoWallets, bg: 'var(--pink-soft)', fg: 'var(--pink)' },
              ].map(
                (grp) =>
                  grp.list.length > 0 && (
                    <div key={grp.label} className="space-y-1.5">
                      <div className="flex items-center justify-between text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                        <span>
                          {grp.label} ({grp.list.length})
                        </span>
                        <button
                          onClick={() => copy(`grp_${grp.label}`, grp.list.join('\n'))}
                          className="font-medium hover:underline cursor-pointer"
                          style={{ color: 'var(--accent)' }}
                        >
                          {copiedId === `grp_${grp.label}` ? '已复制' : '复制全部'}
                        </button>
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {grp.list.slice(0, 20).map((val) => (
                          <button
                            key={val}
                            onClick={() => onHuntIoc(val)}
                            title="点击跨主机与 AD 证据反查"
                            className="px-2 py-0.5 rounded-full font-mono text-[11px] font-medium cursor-pointer break-all text-left"
                            style={{ backgroundColor: grp.bg, color: grp.fg }}
                          >
                            {val}
                          </button>
                        ))}
                      </div>
                    </div>
                  ),
              )}
            </div>
          </div>

          {result.formattedJson && (
            <div className="apple-card rounded-2xl p-5 space-y-2">
              <div className="text-[14px] font-semibold flex items-center gap-2" style={{ color: 'var(--text-primary)' }}>
                <Code2 className="w-4 h-4" style={{ color: 'var(--accent)' }} />
                JSON 结构化美化预览
              </div>
              <pre
                className="p-3.5 rounded-xl font-mono text-[12px] overflow-x-auto max-h-72 overflow-y-auto"
                style={{ backgroundColor: 'var(--bg-code)', color: 'var(--text-primary)' }}
              >
                {result.formattedJson}
              </pre>
            </div>
          )}
        </>
      )}
        </div>
      </div>
      <LoadingProgressOverlay
        visible={analyzing}
        title="正在深度解析长文本载荷"
        stage="正在执行多层解混淆、规则匹配与 IOC 提取..."
        percent={65}
      />
    </div>
  );
}
