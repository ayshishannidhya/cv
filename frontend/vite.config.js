import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import path from 'path'

const nodeModulesDir = path.resolve(import.meta.dirname, 'node_modules')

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
        target: 'http://localhost:8080',
        changeOrigin: true,
        secure: false,
      }
    }
  }
})
