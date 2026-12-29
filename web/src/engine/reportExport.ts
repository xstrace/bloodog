import type { ADSnapshot } from '../types/snapshot';
import type { AuditResult } from './riskRules';
import type { ADGraphEngine } from './graphEngine';

function esc(str: string): string {
  return str
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

const SEV_STYLE: Record<string, { bg: string; fg: string; label: string }> = {
  critical: { bg: 'rgba(255,59,48,0.12)', fg: '#d70015', label: '严重' },
  high: { bg: 'rgba(255,149,0,0.14)', fg: '#c93400', label: '高危' },
  medium: { bg: 'rgba(245,158,11,0.15)', fg: '#9a6700', label: '中危' },
  low: { bg: 'rgba(0,122,255,0.12)', fg: '#007aff', label: '低危' },
};

export function downloadHtmlReport(
  snapshot: ADSnapshot,
  engine: ADGraphEngine,
  audit: AuditResult,
) {
  const { posture, findings } = audit;

  const findingCards = findings
    .map((f) => {
      const affectedList = f.affectedNodeIds
        .slice(0, 15)
        .map((id) => esc(engine.getNode(id)?.name || id))
        .join(', ');
      const more =
        f.affectedNodeIds.length > 15
          ? ` ... 等共 ${f.affectedNodeIds.length} 个对象`
          : '';
      const remList = f.remediation
        .map((r) => `<li>${esc(r)}</li>`)
        .join('');
      const st = SEV_STYLE[f.severity] || SEV_STYLE.low;

      return `
        <div class="card">
          <div class="card-head">
            <span class="badge" style="background:${st.bg};color:${st.fg}">
              ${st.label}
            </span>
            <span class="rule-id">${esc(f.ruleId)}</span>
            <h3>${esc(f.title)}</h3>
          </div>
          <p><strong>检测说明：</strong>${esc(f.summary)}</p>
          <p><strong>安全影响：</strong>${esc(f.impact)}</p>
          <p class="mono"><strong>涉及资产 (${f.affectedNodeIds.length})：</strong>${affectedList}${more}</p>
          <div class="rem">
            <strong>防御加固建议</strong>
            <ol>${remList}</ol>
          </div>
        </div>
      `;
    })
    .join('\n');

  const html = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<title>BloodDog AD 安全评估报告 - ${esc(snapshot.metadata.domain)}</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "PingFang SC", "Microsoft YaHei", system-ui, sans-serif; background: #f5f5f7; color: #1d1d1f; margin: 0; padding: 36px 24px; line-height: 1.6; }
  .wrap { max-width: 1024px; margin: 0 auto; }
  h1 { margin: 0 0 6px; font-size: 28px; font-weight: 700; letter-spacing: -0.02em; color: #1d1d1f; }
  .meta { color: #6e6e73; font-size: 13px; margin-bottom: 24px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; margin-bottom: 28px; }
  .kpi { background: #ffffff; border: 1px solid rgba(0,0,0,0.08); border-radius: 16px; padding: 16px 18px; box-shadow: 0 1px 4px rgba(0,0,0,0.03); }
  .kpi .lbl { font-size: 12px; color: #6e6e73; font-weight: 500; }
  .kpi .val { font-size: 28px; font-weight: 700; color: #1d1d1f; margin-top: 4px; letter-spacing: -0.02em; }
  .card { background: #ffffff; border: 1px solid rgba(0,0,0,0.08); border-radius: 16px; padding: 20px 22px; margin-bottom: 16px; box-shadow: 0 1px 4px rgba(0,0,0,0.03); }
  .card-head { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 10px; }
  .card-head h3 { margin: 0; font-size: 16px; font-weight: 600; color: #1d1d1f; }
  .badge { font-size: 12px; font-weight: 600; padding: 2px 10px; border-radius: 999px; }
  .rule-id { font-family: "SF Mono", ui-monospace, monospace; font-size: 12px; color: #86868b; }
  .mono { font-family: "SF Mono", ui-monospace, monospace; font-size: 12px; color: #1d1d1f; background: #f2f2f7; padding: 10px 12px; border-radius: 10px; }
  .rem { background: rgba(52,199,89,0.1); border: 1px solid rgba(52,199,89,0.24); padding: 12px 16px; border-radius: 12px; margin-top: 12px; font-size: 13px; color: #147a36; }
  .rem ol { margin: 6px 0 0; padding-left: 20px; }
  p { margin: 6px 0; font-size: 13.5px; color: #3a3a3c; }
</style>
</head>
<body>
  <div class="wrap">
    <h1>BloodDog — AD 域身份安全风险评估报告</h1>
    <div class="meta">
      目标域：<strong>${esc(snapshot.metadata.domain)}</strong> |
      域控：${esc(snapshot.metadata.dcHost)} |
      采集时间：${esc(snapshot.metadata.collectedAt)} |
      报告生成：${new Date().toISOString()}
    </div>
    <div class="grid">
      <div class="kpi"><div class="lbl">综合安全评分</div><div class="val" style="color:${posture.score >= 80 ? '#147a36' : posture.score >= 60 ? '#c93400' : '#d70015'}">${posture.score} / 100</div></div>
      <div class="kpi"><div class="lbl">严重风险</div><div class="val" style="color:#d70015">${posture.countsBySeverity.critical}</div></div>
      <div class="kpi"><div class="lbl">高危风险</div><div class="val" style="color:#c93400">${posture.countsBySeverity.high}</div></div>
      <div class="kpi"><div class="lbl">中危风险</div><div class="val" style="color:#9a6700">${posture.countsBySeverity.medium}</div></div>
      <div class="kpi"><div class="lbl">可提权至 Tier-0 主体</div><div class="val" style="color:#007aff">${posture.exposedTier0Principals}</div></div>
      <div class="kpi"><div class="lbl">采集对象总数</div><div class="val">${snapshot.nodes.length}</div></div>
    </div>
    <h2 style="font-size:18px;font-weight:600;margin:24px 0 14px">安全风险明细 (${findings.length} 项)</h2>
    ${findingCards}
  </div>
</body>
</html>`;

  const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `bloodog_report_${snapshot.metadata.domain.toLowerCase()}_${new Date().toISOString().slice(0, 10)}.html`;
  a.click();
  URL.revokeObjectURL(url);
}
