import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import { viteSingleFile } from 'vite-plugin-singlefile';

export default defineConfig({
  base: './',
  plugins: [react(), tailwindcss(), viteSingleFile()],
  server: {
    port: 5173,
    host: '0.0.0.0',
  },
  build: {
    assetsInlineLimit: 100_000_000,
    cssCodeSplit: false,
  },
});
