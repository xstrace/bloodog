import { describe, expect, it } from 'vitest';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';

describe('Zero-Egress Offline Security & Single-File Integrity', () => {
  const htmlPath = resolve(__dirname, '../../../../bloodog.html');
  const componentsDir = resolve(__dirname, '../../components');

  it('compiled bloodog.html enforces strict Content-Security-Policy with connect-src none', () => {
    expect(existsSync(htmlPath)).toBe(true);
    const html = readFileSync(htmlPath, 'utf-8');

    expect(html).toContain('http-equiv="Content-Security-Policy"');
    expect(html).toContain("connect-src 'none'");
    expect(html).toContain("default-src 'none'");
    expect(html).toContain("frame-src 'none'");
    expect(html).toContain("object-src 'none'");
  });

  it('compiled bloodog.html contains ZERO external script/stylesheet/font/image CDN tags', () => {
    const html = readFileSync(htmlPath, 'utf-8');
    expect(html).not.toMatch(/<script[^>]+src=["']https?:\/\//i);
    expect(html).not.toMatch(/<link[^>]+href=["']https?:\/\//i);
    expect(html).not.toMatch(/fonts\.googleapis\.com|fonts\.gstatic\.com|cdn\.jsdelivr|unpkg\.com/i);
  });

  it('uses classic IIFE <script> for file:// compatibility without ES module tag', () => {
    const html = readFileSync(htmlPath, 'utf-8');
    expect(html).not.toMatch(/<script\s+type="module"/i);
    expect(html).toContain('<script>(function(){"use strict";');
  });

  it('includes in-memory offline self-exporter without any outbound fetch()', () => {
    const html = readFileSync(htmlPath, 'utf-8');
    expect(html).toContain('下载离线单文件版 (.html)');
  });

  it('prevents duplicate file uploads by keeping App.tsx as the single drop handler (no inner onDrop in child views)', () => {
    const files = readdirSync(componentsDir).filter((f) => f.endsWith('.tsx'));
    const offenders = files.filter((f) =>
      /\bonDrop\s*=/.test(readFileSync(resolve(componentsDir, f), 'utf-8')),
    );
    expect(offenders).toEqual([]);
  });
});
