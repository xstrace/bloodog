import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import { viteSingleFile } from 'vite-plugin-singlefile';

/**
 * Convert the inlined ES-module <script> in <head> into a classic IIFE <script>
 * at the end of <body> so double-clicking bloodog.html via file:// works reliably
 * across macOS Safari, Chrome, Edge, and Firefox without CORS/module restrictions.
 */
function classicFileProtocolPlugin(): Plugin {
  return {
    name: 'bloodog-classic-file-protocol',
    enforce: 'post',
    generateBundle: {
      order: 'post',
      handler(_options, bundle) {
        for (const file of Object.values(bundle)) {
          if (
            file.type === 'asset' &&
            file.fileName.endsWith('.html') &&
            typeof file.source === 'string'
          ) {
            const html = file.source;
            const startTagMatch = html.match(/<script\s+type="module"[^>]*>/i);
            if (!startTagMatch || startTagMatch.index === undefined) continue;

            const scriptOpenStart = startTagMatch.index;
            const scriptContentStart = scriptOpenStart + startTagMatch[0].length;
            const headEnd = html.lastIndexOf('</head>');
            const scriptCloseStart = html.lastIndexOf(
              '</script>',
              headEnd > 0 ? headEnd : undefined,
            );
            if (scriptCloseStart < scriptContentStart) continue;

            const code = html.slice(scriptContentStart, scriptCloseStart);
            const scriptCloseEnd = scriptCloseStart + '</script>'.length;

            const withoutModuleScript =
              html.slice(0, scriptOpenStart) + html.slice(scriptCloseEnd);
            const bodyCloseIdx = withoutModuleScript.lastIndexOf('</body>');
            if (bodyCloseIdx < 0) continue;

            const classicTag = `<script>(function(){"use strict";\n${code}\n})();</script>\n  `;
            let finalHtml =
              withoutModuleScript.slice(0, bodyCloseIdx) +
              classicTag +
              withoutModuleScript.slice(bodyCloseIdx);

            // Inject strict zero-egress Content-Security-Policy for production single-file HTML:
            // Blocks all outbound fetch/XHR/WebSocket/Beacon/external scripts/fonts/frames at the browser level.
            const cspMeta = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'none'; frame-src 'none'; object-src 'none'; media-src 'none'; worker-src 'none'; form-action 'none'; base-uri 'none';" />`;
            if (!finalHtml.includes('Content-Security-Policy')) {
              const headIdx = finalHtml.indexOf('<head>');
              if (headIdx >= 0) {
                finalHtml =
                  finalHtml.slice(0, headIdx + '<head>'.length) +
                  '\n    ' +
                  cspMeta +
                  finalHtml.slice(headIdx + '<head>'.length);
              }
            }

            file.source = finalHtml;
          }
        }
      },
    },
  };
}

export default defineConfig({
  base: './',
  plugins: [
    react(),
    tailwindcss(),
    viteSingleFile({ removeViteModuleLoader: true }),
    classicFileProtocolPlugin(),
  ],
  server: {
    port: 5173,
    host: '0.0.0.0',
  },
  build: {
    assetsInlineLimit: 100_000_000,
    cssCodeSplit: false,
  },
});
