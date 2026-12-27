# LABEACASH API (etap 1 — poko teste ak Firebase)

## 1. GitHub
1. Kreye yon repo **prive**: `labeacash-api`.
2. Add file → Upload files: `worker.js`, `wrangler.toml`, `firestore-labeacash.rules`, `README.md`.
3. PA JANM mete fichye JSON Service Account la nan GitHub.

## 2. Cloudflare
1. Modifye `ALLOWED_ORIGIN` nan `wrangler.toml`.
2. Workers & Pages → Create → Import a repository → chwazi `labeacash-api` → Deploy.
3. Worker → Settings → Variables and Secrets → Add → Secret:
   `FIREBASE_SERVICE_ACCOUNT` = tout kontni fichye JSON a.
   (Firebase → Project settings → Service accounts → Generate new private key)

## 3. Firebase
1. Firestore → Rules: kopye règ ou genyen yo yon kote an sekirite.
2. Ajoute blòk `firestore-labeacash.rules` la andan `match /databases/{database}/documents`.
3. Publish.

## Apre sa
Chak chanjman ou anrejistre sou GitHub ap deplwaye otomatikman.
