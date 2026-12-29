import { describe, expect, it } from 'vitest';
import { runStaticSolverStep, safeEvalIntExpr } from '../deobfSolver';
import { analyzeTextDeep, TEXT_DEMO_SAMPLES } from '../textAnalyzer';

describe('Safe Offline Static Expression & De-obfuscation Solver', () => {
  it('safely evaluates integer arithmetic and bitwise expressions without eval()', () => {
    expect(safeEvalIntExpr('100 + 4')).toBe(104);
    expect(safeEvalIntExpr('(0x30 + 0x38) ^ 0x00')).toBe(0x68);
    expect(safeEvalIntExpr('0x70 -bxor 0x18')).toBe(0x68);
    expect(safeEvalIntExpr('(10 << 3) + 24')).toBe(104);
    expect(safeEvalIntExpr('0b01101000')).toBe(104);
    // Rejects arbitrary code / non-math tokens strictly
    expect(safeEvalIntExpr('process.exit(1)')).toBeNull();
    expect(safeEvalIntExpr('alert(1)')).toBeNull();
    expect(safeEvalIntExpr('10 / 0')).toBeNull();
  });

  it('solves Windows environment variable char-indexing ($env:ComSpec / $ShellId)', () => {
    const step = runStaticSolverStep(`&($env:ComSpec[4,15,25]-join'') ('whoami')`);
    expect(step).not.toBeNull();
    // C:\Windows\system32\cmd.exe -> [4]='i', [15]='e', [25]='x'
    expect(step!.output.toLowerCase()).toContain("'iex'");

    const shellIdStep = runStaticSolverStep(`$ShellId[1]+$ShellId[13]+'x'`);
    expect(shellIdStep).not.toBeNull();
    // Microsoft.PowerShell -> [1]='i', [13]='e'
    expect(shellIdStep!.output).toBe("'i'+'e'+'x'");
  });

  it('solves string literal indexing & reversal slices', () => {
    const step = runStaticSolverStep(`'ptth'[3,2,1,0]-join''`);
    expect(step).not.toBeNull();
    expect(step!.output).toBe("'http'");

    const rangeStep = runStaticSolverStep(`'xeh'[-1..-3]-join''`);
    expect(rangeStep).not.toBeNull();
    expect(rangeStep!.output).toBe("'hex'");
  });

  it('solves chained .Replace() and -replace obfuscation', () => {
    const s1 = runStaticSolverStep(`('h###t###t###p://198.51.100.23/a@@@b').Replace('###','').Replace('@@@','/')`);
    expect(s1).not.toBeNull();
    expect(s1!.output).toBe("'http://198.51.100.23/a/b'");

    const s2 = runStaticSolverStep(`('htZZtp://evil.test/drop.ps1' -replace 'ZZ','')`);
    expect(s2).not.toBeNull();
    expect(s2!.output).toBe("'http://evil.test/drop.ps1'");
  });

  it('solves arithmetic [char](expr) expressions', () => {
    const expr = `[char](0x60+8)+[char](110+6)+[char](58*2)+[char](120-8)`;
    const step = runStaticSolverStep(expr);
    expect(step).not.toBeNull();
    expect(step!.output).toBe("'h'+'t'+'t'+'p'");
  });

  it('solves Invoke-Obfuscation delimiter -split + octal/decimal [char] pipeline', () => {
    const plain = `http://198.51.100.23/payload.ps1`;
    const octalJoined = Array.from(plain, (c) => c.charCodeAt(0).toString(8)).join('z');
    const obf = `("${octalJoined}" -split 'z' | % { [char][convert]::ToInt16($_, 8) }) -join ''`;
    const step = runStaticSolverStep(obf);
    expect(step).not.toBeNull();
    expect(step!.output).toBe(plain);
  });

  it('solves [System.Text.Encoding]::UTF8.GetString byte arrays', () => {
    const payload = 'http://198.51.100.23/stage';
    const bytes = Array.from(payload, (c) => c.charCodeAt(0)).join(',');
    const step = runStaticSolverStep(`[System.Text.Encoding]::UTF8.GetString([byte[]](${bytes}))`);
    expect(step).not.toBeNull();
    expect(step!.output).toBe(payload);
  });

  it('solves [Array]::Reverse string payloads', () => {
    const payload = 'Invoke-Expression http://198.51.100.23/p.ps1';
    const rev = payload.split('').reverse().join('');
    const step = runStaticSolverStep(`$a = '${rev}'.ToCharArray(); [Array]::Reverse($a); -join $a`);
    expect(step).not.toBeNull();
    expect(step!.output).toBe(payload);
  });

  it('solves static single-byte and multi-byte XOR loops', () => {
    const secret = 'http://198.51.100.23/xor_stage2.ps1';
    const key = [0x4b, 0x21, 0x7e];
    const enc = Array.from(secret, (c, i) => `0x${(c.charCodeAt(0) ^ key[i % key.length]).toString(16)}`).join(', ');
    const script = `$key = [byte[]](0x4b, 0x21, 0x7e)\n$buf = [byte[]](${enc})\nfor($i=0;$i -lt $buf.Length;$i++){ $buf[$i] = $buf[$i] -bxor $key[$i % $key.Length] }`;
    const step = runStaticSolverStep(script);
    expect(step).not.toBeNull();
    expect(step!.output).toBe(secret);
  });

  it('end-to-end unwraps the multi-stage Invoke-Obfuscation demo sample in analyzeTextDeep', () => {
    const demo = TEXT_DEMO_SAMPLES.find((s) => s.id === 'ps_solver');
    expect(demo).toBeDefined();
    const res = analyzeTextDeep(demo!.text, demo!.label);
    expect(res.layers.length).toBeGreaterThanOrEqual(2);
    expect(res.finalText).toContain('iex');
    expect(res.finalText).toContain('http://198.51.100.23:8080/beacon.ps1');
    expect(res.iocs.publicIps).toContain('198.51.100.23');
    expect(res.iocs.urls).toContain('http://198.51.100.23:8080/beacon.ps1');
    expect(res.verdict === 'malicious' || res.verdict === 'suspicious').toBe(true);
  });
});
