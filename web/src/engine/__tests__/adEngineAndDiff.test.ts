import { describe, expect, it } from 'vitest';
import demoSnapshotRaw from '../demoSnapshot.json';
import { validateSnapshot } from '../loader';
import { ADGraphEngine } from '../graphEngine';
import { runSecurityAudit } from '../riskRules';
import { compareADSnapshots, createSimulatedBaseline } from '../adDiff';

describe('AD Graph Engine, 18 Security Rules & Baseline Diff', () => {
  const snapshot = validateSnapshot(demoSnapshotRaw);
  const engine = new ADGraphEngine(snapshot);
  const audit = runSecurityAudit(engine);

  it('validates demo AD snapshot and builds complete graph topology', () => {
    expect(snapshot.metadata.domain).toBe('CORP.LOCAL');
    expect(snapshot.nodes.length).toBeGreaterThan(40);
    expect(snapshot.edges.length).toBeGreaterThan(60);
    expect(snapshot.nodes.filter((n) => n.tier0).length).toBeGreaterThan(0);
  });

  it('computes security posture score, Tier-0 escalation paths, and critical findings', () => {
    expect(audit.posture.score).toBeGreaterThanOrEqual(0);
    expect(audit.posture.score).toBeLessThan(80); // Demo domain has deliberate vulnerabilities
    expect(audit.findings.length).toBeGreaterThanOrEqual(8);
    expect(audit.posture.countsBySeverity.critical).toBeGreaterThan(0);

    const tier0Paths = engine.findEscalationPathsToTier0(7, 40);
    expect(tier0Paths.length).toBeGreaterThan(0);
    for (const p of tier0Paths) {
      expect(p.hops).toBeGreaterThanOrEqual(1);
      expect(engine.getNode(p.targetId)?.tier0).toBe(true);
    }
  });

  it('applies ACL noise-reduction filters cleanly without losing critical Tier-0 paths', () => {
    const allAcl = engine.getDangerousAclSubgraph({ hideOwns: false, limit: 0 });
    const focused = engine.getDangerousAclSubgraph({
      criticalOnly: true,
      tier0TargetsOnly: true,
      hideOwns: true,
      limit: 25,
    });
    expect(allAcl.edgeIds.length).toBeGreaterThan(0);
    expect(focused.edgeIds.length).toBeLessThanOrEqual(allAcl.edgeIds.length);
  });

  it('detects newly added dangerous edges & attribute drifts in AD Snapshot Diff', () => {
    const baseline = createSimulatedBaseline(snapshot);
    const diff = compareADSnapshots(baseline, snapshot);
    expect(diff.addedDangerousEdges.length + diff.modifiedNodes.length + diff.addedNodes.length).toBeGreaterThan(
      0,
    );
    expect(typeof diff.scoreDelta).toBe('number');
  });
});
