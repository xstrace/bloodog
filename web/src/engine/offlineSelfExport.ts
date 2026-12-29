/**
 * Self-Contained Offline HTML Exporter
 * Reconstructs a clean, zero-data, double-clickable `bloodog.html` directly from the
 * currently running single-file page in memory — ZERO network requests (strictly compliant
 * with `connect-src 'none'` CSP) and ZERO leakage of any loaded user data.
 */

export function buildStandaloneOfflineHtml(doc: Document): string | null {
  // Locate the inlined production IIFE application bundle script
  const inlineScripts = Array.from(doc.querySelectorAll('script')).filter(
    (s) => !s.getAttribute('src') && (s.textContent || '').trim().length > 10_000,
  );
  if (inlineScripts.length === 0) return null;

  // Choose the largest inline script (the compiled application bundle)
  const bundleScript = inlineScripts.reduce((best, curr) =>
    (curr.textContent?.length || 0) > (best.textContent?.length || 0) ? curr : best,
  );

  const headParts: string[] = [];
  for (const el of Array.from(doc.head.children)) {
    const tag = el.tagName.toLowerCase();
    if (tag === 'meta' || tag === 'title' || tag === 'style') {
      headParts.push(el.outerHTML);
    } else if (tag === 'link') {
      const href = el.getAttribute('href') || '';
      // Keep only self-contained data-URI links (e.g. inline SVG favicon); drop any external URL
      if (href.startsWith('data:')) {
        headParts.push(el.outerHTML);
      }
    }
  }

  return [
    '<!doctype html>',
    '<html lang="zh-CN">',
    '  <head>',
    ...headParts.map((part) => `    ${part}`),
    '  </head>',
    '  <body>',
    '    <div id="root"></div>',
    `    <script>${bundleScript.textContent}</script>`,
    '  </body>',
    '</html>',
    '',
  ].join('\n');
}

export function downloadStandaloneOfflineApp(
  filename = 'bloodog.html',
): { ok: boolean; sizeBytes?: number; reason?: string } {
  const html = buildStandaloneOfflineHtml(document);
  if (!html) {
    return {
      ok: false,
      reason: '当前处于开发调试模式（非单文件构建），请在 GitHub Pages 或单文件版中使用此功能。',
    };
  }

  const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);

  return { ok: true, sizeBytes: blob.size };
}
