import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

function guardianHealthPlugin() {
  return {
    name: 'guardian-health-endpoint',
    configureServer(server) {
      server.middlewares.use('/health', (req, res, next) => {
        if (req.method === 'GET') {
          res.statusCode = 200
          res.setHeader('Content-Type', 'application/json')
          res.end(JSON.stringify({ status: 'ok', service: 'frontend' }))
          return
        }
        next()
      })
    },
  }
}

// https://vite.dev/config/
export default defineConfig({
  plugins: [react(), guardianHealthPlugin()],
  server: {
    host: '0.0.0.0',
    port: 5173,
    strictPort: true,
  },
})
