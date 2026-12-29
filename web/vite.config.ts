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
            file.source =
              withoutModuleScript.slice(0, bodyCloseIdx) +
              classicTag +
              withoutModuleScript.slice(bodyCloseIdx);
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
