import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import { wgslVitePlugin } from 'vgpu/client'

export default defineConfig({
  plugins: [wgslVitePlugin(), react(), tailwindcss()],
  server: {
    host: true,
    proxy: {
      // Keep the read-only data API loopback-only. Only the identity-verification
      // request is forwarded for the optional local Google sign-in preview.
      '/api/v1/auth/google': {
        target: 'http://127.0.0.1:8765',
        changeOrigin: false,
      },
    },
  },
})
