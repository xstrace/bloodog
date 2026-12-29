import { describe, expect, it } from 'vitest';
import { gunzipSync } from 'fflate';
import { buildTerminalOneLiner, EMBEDDED_COLLECTORS } from '../embeddedCollectors';

describe('Embedded Collector Terminal One-Liner Builder', () => {
  it('generates valid gzip+base64 multi-line heredoc commands with every base64 line <= 76 chars', () => {
    for (const id of ['linux', 'macos', 'windows', 'ad'] as const) {
      const res = buildTerminalOneLiner(id, { useSudo: true });
      const lines = res.command.split('\n');

      // Extract the base64 lines between header and footer
      const b64Lines =
        id === 'windows'
          ? lines.slice(1, lines.findIndex((l) => l.startsWith("'@")))
          : lines.slice(1, lines.indexOf('BLOODOG_EOF'));

      expect(b64Lines.length).toBeGreaterThan(10);
      // Every single Base64 line must be <= 76 chars to avoid 4096B TTY canonical line buffer truncation!
      for (const l of b64Lines) {
        expect(l.length).toBeLessThanOrEqual(76);
      }

      // Decode Base64 -> gunzip and verify byte-for-byte match against original collector script!
      const b64 = b64Lines.join('');
      const bin = atob(b64);
      const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
      const recovered = new TextDecoder('utf-8', { ignoreBOM: true }).decode(gunzipSync(bytes));
      expect(recovered).toBe(EMBEDDED_COLLECTORS[id].content);
    }
  });

  it('respects useSudo flag for Linux and macOS and uses base64 -D on macOS', () => {
    const macSudo = buildTerminalOneLiner('macos', { useSudo: true });
    expect(macSudo.command).toContain("base64 -D <<'BLOODOG_EOF'");
    expect(macSudo.command).toContain('sudo bash /tmp/.bd_triage.sh');
    expect(macSudo.command).toContain('rm -f /tmp/.bd_triage.sh');

    const linNoSudo = buildTerminalOneLiner('linux', { useSudo: false });
    expect(linNoSudo.command).toContain("base64 -d <<'BLOODOG_EOF'");
    expect(linNoSudo.command).not.toContain('sudo bash');
    expect(linNoSudo.command).toContain('&& bash /tmp/.bd_triage.sh');
  });
});
