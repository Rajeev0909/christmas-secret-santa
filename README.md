# Christmas Secret Santa

A Christmas-themed Secret Santa web app where the admin adds everyone, gets **one single link** for the whole group, and each person opens that link, selects their own name, and draws a unique match that never repeats.

## Recommended: GitHub + Netlify (Cross-Device Sync Across All Phones)

When connected to GitHub, Netlify automatically installs `@netlify/database` + `@netlify/functions`, provisions a Postgres database, applies `netlify/database/migrations/20261208000001_init.sql`, and deploys `netlify/functions/api.mts`. That makes **Already chosen** lock and 4-digit PINs sync live across everyone's separate phones.

1. Create a GitHub repo (e.g. `christmas-secret-santa`) and upload all files from this folder (`index.html`, `package.json`, `netlify.toml`, `netlify/`).
2. In Netlify, open your project (`https://app.netlify.com/projects/christmas-secret-santa-2026/configuration/deploys#continuous-deployment`) → **Link repository** → choose **GitHub** → select your repo → **Deploy**.
3. Open `https://christmas-secret-santa-2026.netlify.app` — it will automatically switch to live database mode (`?room=...`)!

## Option 2: GitHub Pages Alone (Static Only — No Cross-Phone Sync)

If you only turn on GitHub Pages (`Settings → Pages → main / (root)`), GitHub serves `index.html` statically with no database: matches never repeat, and re-selecting a name is blocked on the same browser/device, but separate phones cannot see each other's picks.

## Option 3: Local / Docker Python Server

```powershell
python server.py
```

Then open http://localhost:8080, or deploy with `Dockerfile` / `render.yaml`.
