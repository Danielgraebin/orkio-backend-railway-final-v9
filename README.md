# 777 Efata Orkio — Backend (South Summit)

## Railway plugins
- Postgres (required)
- Volume (recommended) mounted at `/data` (FILES_DIR)

## ENV (Railway Variables)
- NODE_ENV=production
- PORT=8080 (Railway injeta)
- DATABASE_URL=... (Railway injeta ao conectar Postgres)
- JWT_SECRET=string_forte
- ENCRYPTION_KEY=32_bytes_base64 (ou string longa) — usado para criptografar OpenAI key
- ADMIN_INVITE_CODE=EFATA777
- MASTER_ADMINS=daniel@patroai.com,dangraebin@gmail.com
- CORS_ORIGIN=https://SEU_FRONTEND.up.railway.app
- FILES_DIR=/data/files

## Endpoints principais
- GET /health
- GET /api/info

Auth:
- POST /api/auth/register
- POST /api/auth/login
- GET  /api/me

Admin:
- POST /api/admin/register (invite code)
- POST /api/admin/login
- POST /api/admin/settings/openai-key  (admin) { apiKey }
- GET  /api/admin/settings/status       (admin)
- GET  /api/admin/users                 (admin)
- GET  /api/admin/audit                 (admin)

Chat:
- POST /api/chat/conversations          (auth)
- GET  /api/chat/conversations          (auth)
- GET  /api/chat/conversations/:id      (auth)
- POST /api/chat/send                   (auth) { conversationId, message }

Uploads:
- POST /api/files/upload (auth) multipart: file + scope=chat|kb + conversationId?
- POST /api/kb/index/:docId (admin)  (re-index doc)
