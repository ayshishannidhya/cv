import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import path from 'path'

const nodeModulesDir = path.resolve(import.meta.dirname, 'node_modules')
const backendUrl = process.env.CLOUDVAULT_BACKEND_URL || 'http://localhost:8080'

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      react: path.resolve(nodeModulesDir, 'react'),
      'react-dom': path.resolve(nodeModulesDir, 'react-dom'),
      '@supabase/supabase-js': path.resolve(nodeModulesDir, '@supabase/supabase-js'),
      'lucide-react': path.resolve(nodeModulesDir, 'lucide-react'),
      'react-router-dom': path.resolve(nodeModulesDir, 'react-router-dom'),
      'react-hot-toast': path.resolve(nodeModulesDir, 'react-hot-toast'),
    },
  },
  server: {
    port: 5173,
    fs: {
      allow: ['..'],
    },
    proxy: {
      '/api': {
        target: backendUrl,
        changeOrigin: true,
        secure: false,
        timeout: 120000,
        proxyTimeout: 120000,
        configure: (proxy) => {
          proxy.on('error', (err, _req, res) => {
            const isConnRefused =
              err?.code === 'ECONNREFUSED' ||
              err?.errors?.some((e) => e?.code === 'ECONNREFUSED');
            if (res && typeof res.writeHead === 'function' && !res.headersSent) {
              res.writeHead(503, { 'Content-Type': 'application/json' });
              res.end(
                JSON.stringify({
                  error: isConnRefused
                    ? 'Backend server is unavailable. Start the Spring Boot backend and try again.'
                    : 'Backend proxy error. Please try again.',
                })
              );
            }
          });
        },
      }
    }
  }
})
