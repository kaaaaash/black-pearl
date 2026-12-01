# Black Pearl web experience

This React/Vite app contains the public-facing landing-page preview and the
operator-console demo. The dashboard uses sample records unless the optional
local read-only API is configured.

## Start it

```powershell
npm install
npm run dev -- --host 0.0.0.0
```

Open the address Vite prints. `/` is the landing page; `/dashboard` is the
console preview; `/profile` is the optional Google identity preview. The
dashboard clearly identifies demo data and does not connect to or change a
Kubernetes cluster.

## Optional local data

Copy `.env.example` to `.env.local`, set `VITE_KRAKEN_API_URL` to the local
API address, and restart Vite. The API only reads Hunter snapshots and the
Dead Man's Chest. See [`../kraken/api/README.md`](../kraken/api/README.md) for
its setup and security limits. Leave the setting blank to keep the demo data.

## Useful commands

```powershell
npm run build
npm run lint
```

The landing page uses GSAP and Lenis for motion. The dashboard's Abyss Core
uses WebGPU when available and falls back to a CSS-rendered black-hole scene.

## Google profile preview

Google sign-in is disabled until a Google **Web application** OAuth client ID
is configured in both the root `.env` (`GOOGLE_CLIENT_ID`) and this app's
`.env.local` (`VITE_GOOGLE_CLIENT_ID`). Install the backend requirements and
start the local Kraken API for server-side token verification. Only the auth
verification route is proxied by Vite; it does not persist an account or
session. See [`../kraken/api/README.md`](../kraken/api/README.md) for setup.

For local sign-in, open `http://localhost:5173`. Google requires HTTPS for
phone/LAN origins, so `http://10.x.x.x:5173` can preview the responsive layout
but cannot complete Google sign-in. Keep the development server on a trusted
local network; do not expose it to the public internet.
