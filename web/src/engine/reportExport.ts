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

const SEV_COLOR: Record<string, string> = {
  critical: '#f43f5e',
  high: '#f97316',
  medium: '#eab308',
  low: '#38bdf8',
};

const SEV_LABEL: Record<string, string> = {
  critical: '严重',
  high: '高危',
  medium: '中危',
  low: '低危',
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

      return `
        <div class="card">
          <div class="card-head">
            <span class="badge" style="background:${SEV_COLOR[f.severity]}22;color:${SEV_COLOR[f.severity]};border-color:${SEV_COLOR[f.severity]}55">
              ${SEV_LABEL[f.severity]}
            </span>
            <span class="rule-id">${esc(f.ruleId)}</span>
            <h3>${esc(f.title)}</h3>
          </div>
          <p><strong>检测说明：</strong>${esc(f.summary)}</p>
          <p><strong>安全影响：</strong>${esc(f.impact)}</p>
          <p class="mono"><strong>涉及资产 (${f.affectedNodeIds.length})：</strong>${affectedList}${more}</p>
          <div class="rem">
            <strong>防御加固建议：</strong>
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
  body { font-family: "PingFang SC", "Microsoft YaHei", system-ui, sans-serif; background: #0b1120; color: #e2e8f0; margin: 0; padding: 32px; line-height: 1.6; }
  .wrap { max-width: 1024px; margin: 0 auto; }
  h1 { margin: 0 0 6px; font-size: 26px; color: #fff; }
  .meta { color: #94a3b8; font-size: 13px; margin-bottom: 24px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; margin-bottom: 28px; }
  .kpi { background: #131c31; border: 1px solid #24324d; border-radius: 12px; padding: 14px 16px; }
  .kpi .lbl { font-size: 12px; color: #94a3b8; }
  .kpi .val { font-size: 26px; font-weight: 700; color: #fff; margin-top: 4px; }
  .card { background: #11192c; border: 1px solid #23304a; border-radius: 14px; padding: 18px 20px; margin-bottom: 16px; }
  .card-head { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 10px; }
  .card-head h3 { margin: 0; font-size: 16px; color: #fff; }
  .badge { font-size: 12px; font-weight: 600; padding: 2px 9px; border-radius: 6px; border: 1px solid; }
  .rule-id { font-family: monospace; font-size: 12px; color: #94a3b8; }
  .mono { font-family: monospace; font-size: 12px; color: #cbd5e1; background: #0a101d; padding: 10px 12px; border-radius: 8px; }
  .rem { background: #0a1f1c; border: 1px solid #134e4a; padding: 12px 16px; border-radius: 10px; margin-top: 12px; font-size: 13px; color: #a7f3d0; }
  .rem ol { margin: 6px 0 0; padding-left: 20px; }
  p { margin: 6px 0; font-size: 13.5px; }
</style>
</head>
<body>
  <div class="wrap">
    <h1>BloodDog — AD 域身份安全风险评估报告</h1>
    <div class="meta">
      目标域：<strong>${esc(snapshot.metadata.domain)}</strong> |
      域控：${esc(snapshot.metadata.dcHost)} |
      采集时间：${esc(snapshot.metadata.collectedAt)} |
      报告生成时间：${new Date().toISOString()}
    </div>
    <div class="grid">
      <div class="kpi"><div class="lbl">安全态势评分</div><div class="val">${posture.score} / 100 (${posture.grade})</div></div>
      <div class="kpi"><div class="lbl">严重 / 高危风险</div><div class="val" style="color:#f43f5e">${posture.countsBySeverity.critical} / ${posture.countsBySeverity.high}</div></div>
      <div class="kpi"><div class="lbl">中危 / 低危风险</div><div class="val" style="color:#eab308">${posture.countsBySeverity.medium} / ${posture.countsBySeverity.low}</div></div>
      <div class="kpi"><div class="lbl">身份资产总数</div><div class="val">${snapshot.nodes.length}</div></div>
      <div class="kpi"><div class="lbl">Tier-0 提权路径</div><div class="val" style="color:#fb923c">${audit.tier0Paths.length}</div></div>
    </div>
    <h2>详细安全风险与加固建议 (${findings.length} 项)</h2>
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
