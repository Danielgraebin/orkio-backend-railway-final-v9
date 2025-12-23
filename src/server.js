import Fastify from "fastify";
import cors from "@fastify/cors";
import jwt from "@fastify/jwt";
import rateLimit from "@fastify/rate-limit";
import multipart from "@fastify/multipart";
import bcrypt from "bcryptjs";
import crypto from "node:crypto";
import dotenv from "dotenv";
import fs from "fs/promises";
import path from "path";
import { nanoid } from "nanoid";

import { createPool, migrate } from "./db.js";
import { encrypt, decrypt } from "./crypto.js";
import { chatCompletion } from "./openai.js";
import { extractText } from "./text_extract.js";
import { indexDocument, ragRetrieve, buildContext } from "./rag.js";

dotenv.config();

const app = Fastify({ logger: true });
// ---- AE-02 Guard: prevent Railway crashes on duplicated route registration ----
(() => {
  const _route = app.route.bind(app);
  const seen = new Set();
  app.route = (opts) => {
    try {
      const methods = Array.isArray(opts.method) ? opts.method : [opts.method];
      for (const mm of methods) {
        const key = `${String(mm).toUpperCase()}:${opts.url}`;
        if (seen.has(key)) return; // ignore duplicates instead of crashing
        seen.add(key);
      }
    } catch {}
    return _route(opts);
  };
})();
// -----------------------------------------------------------------------------


const PORT = Number(process.env.PORT || 8080);
const NODE_ENV = process.env.NODE_ENV || "production";
const CORS_ORIGIN = process.env.CORS_ORIGIN || "*";
const JWT_SECRET = process.env.JWT_SECRET || "";
const ENCRYPTION_KEY = process.env.ENCRYPTION_KEY || "";
const ADMIN_INVITE_CODE = process.env.ADMIN_INVITE_CODE || "EFATA777";
const MASTER_ADMINS = (process.env.MASTER_ADMINS || "").split(",").map(s => s.trim().toLowerCase()).filter(Boolean);
const MASTER_ADMIN_PASSWORD = process.env.MASTER_ADMIN_PASSWORD || "";
const FILES_DIR = process.env.FILES_DIR || "/data/files";
const DEFAULT_CHAT_MODEL = process.env.DEFAULT_CHAT_MODEL || "gpt-4o-mini";
const DEFAULT_EMBED_MODEL = process.env.DEFAULT_EMBED_MODEL || "text-embedding-3-small";

if (!JWT_SECRET) {
  app.log.warn("JWT_SECRET ausente. Defina no Railway.");
}
if (!ENCRYPTION_KEY) {
  app.log.warn("ENCRYPTION_KEY ausente. Defina no Railway.");
}

const pool = createPool(process.env.DATABASE_URL || process.env.URL_DO_BANCO_DE_DADOS || process.env.URL_DO_BANCO_DE_DADOS_PUBLICA || process.env.URL_PUBLICA_DO_BANCO_DE_DADOS);

function nowISO() { return new Date().toISOString(); }

async function audit(actor, action, meta = {}) {
  await pool.query(
    "INSERT INTO audit_logs (id, actor_id, actor_email, actor_role, action, meta) VALUES ($1,$2,$3,$4,$5,$6::jsonb)",
    [nanoid(10), actor?.id || null, actor?.email || null, actor?.role || "anon", action, JSON.stringify(meta)]
  );
}

async function getSetting(key) {
  const r = await pool.query("SELECT value_enc FROM settings WHERE key=$1", [key]);
  return r.rows[0]?.value_enc || null;
}

async function setSetting(key, plaintext) {
  const enc = encrypt(plaintext, ENCRYPTION_KEY);
  await pool.query(
    "INSERT INTO settings (key, value_enc, updated_at) VALUES ($1,$2,now()) ON CONFLICT (key) DO UPDATE SET value_enc=EXCLUDED.value_enc, updated_at=now()",
    [key, enc]
  );
}


async function getOpenAIKey() {
  const enc = await getSetting("openai_api_key");
  if (!enc) return null;
  try { return decrypt(enc, ENCRYPTION_KEY); } catch { return null; }
}

// CORS
await app.register(cors, {
  origin: (origin, cb) => {
    if (!origin) return cb(null, true);
    if (CORS_ORIGIN === "*") return cb(null, true);
    const allowed = CORS_ORIGIN.split(",").map(s => s.trim()).filter(Boolean);
    cb(null, allowed.includes(origin));
  },
  credentials: true
});

await app.register(jwt, { secret: JWT_SECRET || "dev_unsafe" });
await app.register(rateLimit, { max: 120, timeWindow: "1 minute" });

await app.register(multipart, {
  limits: {
    fileSize: 25 * 1024 * 1024 // 25MB MVP
  }
});

async function requireAuth(req, reply) {
  try {
    await req.jwtVerify();
    return req.user;
  } catch {
    reply.code(401).send({ ok: false, error: "Unauthorized" });
    return null;
  }
}

function requireRole(roles) {
  const allowed = Array.isArray(roles) ? roles : [roles];
  return async (req, reply) => {
    const u = await requireAuth(req, reply);
    if (!u) return null;
    if (!allowed.includes(u.role)) {
      reply.code(403).send({ ok: false, error: "Forbidden" });
      return null;
    }
    return u;
  };
}

async function requireApproved(req, reply) {
  const u = await requireAuth(req, reply);
  if (!u) return null;
  const r = await pool.query("SELECT status, role FROM users WHERE id=$1", [u.id]);
  const status = r.rows[0]?.status || "pending";
  const role = r.rows[0]?.role || u.role || "user";
  if (role === "admin" || role === "superadmin") return u;
  if (status !== "approved") {
    reply.code(403).send({ ok: false, error: status === "blocked" ? "Conta bloqueada" : "Aguardando aprovação do admin" });
    return null;
  }
  return u;
}



function normalizeEmail(email) { return String(email || "").trim().toLowerCase(); }

function signUser(user) {
  return app.jwt.sign({ id: user.id, email: user.email, name: user.name, role: user.role }, { expiresIn: "7d" });
}

async function upsertMasterAdmins() {
  if (!MASTER_ADMINS.length) return;

  for (const email of MASTER_ADMINS) {
    const existing = await pool.query("SELECT id, role, status FROM users WHERE email=$1", [email]);

    if (existing.rowCount === 0) {
      // Auto-create only if an initial password is provided
      if (!MASTER_ADMIN_PASSWORD) continue;

      const id = crypto.randomUUID();
      const name = "Master Admin";
      const password_hash = await bcrypt.hash(String(MASTER_ADMIN_PASSWORD), 10);

      await pool.query(
        "INSERT INTO users (id, email, name, password_hash, role, status) VALUES ($1,$2,$3,$4,'superadmin','approved')",
        [id, email, name, password_hash]
      );

      app.log.info({ email }, "Master admin auto-created");
      continue;
    }

    // Ensure correct role + approved
    await pool.query("UPDATE users SET role='superadmin', status='approved' WHERE email=$1", [email]);
  }
}

// ---- routes
app.get("/", async () => ({ message: "Backend online. Use /health ou /api/info" }));

app.get("/health", async () => ({ ok: true, service: "777-efata-orkio-backend", env: NODE_ENV, ts: nowISO() }));

app.get("/api/health", async () => ({ ok: true, service: "777-efata-orkio-backend", env: NODE_ENV, ts: nowISO() }));

app.get("/api/info", async () => ({
  ok: true,
  endpoints: {
    auth: ["/api/auth/register", "/api/auth/login", "/api/admin/register", "/api/admin/login", "/api/me"],
    admin: ["/api/admin/settings/openai-key", "/api/admin/settings/status", "/api/admin/users", "/api/admin/audit"],
    chat: ["/api/chat/conversations", "/api/chat/send"],
    files: ["/api/files/upload"],
    rag: ["/api/kb/index/:docId"]
  }
}));

// ---- auth user
app.post("/api/auth/register", async (req, reply) => {
  const { email, password, name } = req.body || {};
  const e = normalizeEmail(email);
  if (!e || !password || !name) return reply.code(400).send({ ok: false, error: "Missing fields" });
  const exists = await pool.query("SELECT 1 FROM users WHERE email=$1", [e]);
  if (exists.rowCount) return reply.code(409).send({ ok: false, error: "Email already exists" });

  const passwordHash = await bcrypt.hash(String(password), 10);
  const role = MASTER_ADMINS.includes(e) ? "superadmin" : "user";

  const user = { id: nanoid(12), email: e, name: String(name).trim(), passwordHash, role, status: (role === 'admin' || role === 'superadmin') ? 'approved' : 'pending' };
  await pool.query("INSERT INTO users (id,email,name,password_hash,role,status) VALUES ($1,$2,$3,$4,$5,$6)",
    [user.id, user.email, user.name, user.passwordHash, user.role, user.status]);

  await audit({ id: user.id, email: user.email, role: user.role }, "user.register", { email: e });

  const token = signUser(user);
  return { ok: true, token, user: { id: user.id, email: user.email, name: user.name, role: user.role, status: user.status } };
});

app.post("/api/auth/login", async (req, reply) => {
  const { email, password } = req.body || {};
  const e = normalizeEmail(email);
  const r = await pool.query("SELECT id,email,name,password_hash,role,status FROM users WHERE email=$1", [e]);
  const user = r.rows[0];
  if (!user) return reply.code(401).send({ ok: false, error: "Invalid credentials" });

  const ok = await bcrypt.compare(String(password), user.password_hash);
  if (!ok) return reply.code(401).send({ ok: false, error: "Invalid credentials" });

  // promote master admins
  if (MASTER_ADMINS.includes(e) && user.role !== "superadmin") {
    await pool.query("UPDATE users SET role='superadmin' WHERE email=$1", [e]);
    user.role = "superadmin";
  }

  await audit({ id: user.id, email: user.email, role: user.role }, "user.login", { email: e });

  const token = signUser({ id: user.id, email: user.email, name: user.name, role: user.role });
  return { ok: true, token, user: { id: user.id, email: user.email, name: user.name, role: user.role, status: user.status } };
});

// admin register/login (invite)
app.post("/api/admin/register", async (req, reply) => {
  const { email, password, name, inviteCode } = req.body || {};
  if (String(inviteCode || "").trim() !== ADMIN_INVITE_CODE) {
    return reply.code(403).send({ ok: false, error: "Invalid invite code" });
  }
  const e = normalizeEmail(email);
  if (!e || !password || !name) return reply.code(400).send({ ok: false, error: "Missing fields" });
  const exists = await pool.query("SELECT 1 FROM users WHERE email=$1", [e]);
  if (exists.rowCount) return reply.code(409).send({ ok: false, error: "Email already exists" });

  const passwordHash = await bcrypt.hash(String(password), 10);
  const role = MASTER_ADMINS.includes(e) ? "superadmin" : "admin";
  const id = nanoid(12);

  await pool.query("INSERT INTO users (id,email,name,password_hash,role,status) VALUES ($1,$2,$3,$4,$5,$6)",
    [id, e, String(name).trim(), passwordHash, role, "approved"]);

  await audit({ id, email: e, role }, "admin.register", { email: e });

  const token = signUser({ id, email: e, name: String(name).trim(), role });
  return { ok: true, token, user: { id, email: e, name: String(name).trim(), role } };
});

app.post("/api/admin/login", async (req, reply) => {
  const { email, password } = req.body || {};
  const e = normalizeEmail(email);

  if (!e || !password) {
    return reply.code(400).send({ ok: false, error: "Missing fields" });
  }

  const r = await pool.query("SELECT id,email,name,password_hash,role,status FROM users WHERE email=$1", [e]);
  const user = r.rows[0];

  // promote master admins even if the account was previously created as "user"
  if (user && MASTER_ADMINS.includes(e) && user.role !== "superadmin") {
    await pool.query("UPDATE users SET role='superadmin', status='approved' WHERE email=$1", [e]);
    user.role = "superadmin";
    user.status = "approved";
  }

  // allow only admin/superadmin
  if (!user || !["admin", "superadmin"].includes(user.role)) {
    return reply.code(401).send({ ok: false, error: "Invalid credentials" });
  }

  const ok = await bcrypt.compare(String(password), user.password_hash);
  if (!ok) return reply.code(401).send({ ok: false, error: "Invalid credentials" });

  await audit({ id: user.id, email: user.email, role: user.role }, "admin.login", { email: e });

  const token = signUser({ id: user.id, email: user.email, name: user.name, role: user.role });
  return { ok: true, token, user: { id: user.id, email: user.email, name: user.name, role: user.role, status: user.status } };
});


app.get("/api/me", async (req, reply) => {
  const u = await requireAuth(req, reply);
  if (!u) return;
  return { ok: true, user: u };
});

// Admin settings: set OpenAI key
app.post("/api/admin/settings/openai-key", async (req, reply) => {
  const u = await requireRole(["admin","superadmin"])(req, reply);
  if (!u) return;
  const { apiKey, key } = req.body || {};
  const _apiKey = (apiKey ?? key);
  const k = String(_apiKey || "").trim();
  if (!k.startsWith("sk-")) return reply.code(400).send({ ok: false, error: "Invalid API key format" });
  if (!ENCRYPTION_KEY) return reply.code(500).send({ ok: false, error: "ENCRYPTION_KEY not set on server" });

  await setSetting("openai_api_key", k);
  await audit(u, "openai.key.set", { last4: k.slice(-4) });

  return { ok: true, stored: true, last4: k.slice(-4) };
});

app.get("/api/admin/settings/status", async (req, reply) => {
  const u = await requireRole(["admin","superadmin"])(req, reply);
  if (!u) return;
  const enc = await getSetting("openai_api_key");
  const ok = Boolean(enc);
  return { ok: true, openaiKeyStored: ok, keyStored: ok, chatModel: DEFAULT_CHAT_MODEL, embedModel: DEFAULT_EMBED_MODEL };
});

app.get("/api/admin/users", async (req, reply) => {
  const u = await requireRole(["admin","superadmin"])(req, reply);
  if (!u) return;
  const r = await pool.query("SELECT id,email,name,role,status,created_at FROM users ORDER BY created_at DESC LIMIT 200");
  return { ok: true, users: r.rows };
});

app.get("/api/admin/audit", async (req, reply) => {
  const u = await requireRole(["admin","superadmin"])(req, reply);
  if (!u) return;
  const r = await pool.query("SELECT id,ts,actor_email,actor_role,action,meta FROM audit_logs ORDER BY ts DESC LIMIT 200");
  return { ok: true, items: r.rows };
});

app.get("/api/admin/users/pending", async (req, reply) => {
  const admin = await requireRole(["admin","superadmin"])(req, reply);
  if (!admin) return;
  const r = await pool.query("SELECT id,email,name,role,status,created_at FROM users WHERE status='pending' ORDER BY created_at DESC LIMIT 200");
  return { ok: true, users: r.rows };
});

app.post("/api/admin/users/:id/approve", async (req, reply) => {
  const admin = await requireRole(["admin","superadmin"])(req, reply);
  if (!admin) return;
  const userId = req.params.id;
  await pool.query("UPDATE users SET status='approved' WHERE id=$1", [userId]);
  await audit(admin, "admin.user.approve", { userId });
  return { ok: true };
});

app.post("/api/admin/users/:id/block", async (req, reply) => {
  const admin = await requireRole(["admin","superadmin"])(req, reply);
  if (!admin) return;
  const userId = req.params.id;
  await pool.query("UPDATE users SET status='blocked' WHERE id=$1", [userId]);
  await audit(admin, "admin.user.block", { userId });
  return { ok: true };
});



// Admin KB upload: wrapper around document ingestion (scope=kb) for admins
app.post("/api/admin/kb/upload", async (req, reply) => {
  const admin = await requireRole(["admin","superadmin"])(req, reply);
  if (!admin) return;

  await fs.mkdir(FILES_DIR, { recursive: true });

  const parts = req.parts();
  let fileSaved = null;

  for await (const part of parts) {
    if (part.type === "file") {
      const id = nanoid(12);
      const safeName = String(part.filename || "upload.bin").replace(/[^a-zA-Z0-9._-]/g, "_");
      const outPath = path.join(FILES_DIR, `${id}__${safeName}`);

      const chunks = [];
      for await (const chunk of part.file) chunks.push(chunk);
      const buf = Buffer.concat(chunks);

      await fs.writeFile(outPath, buf);

      fileSaved = {
        id,
        filename: safeName,
        mime: part.mimetype || "application/octet-stream",
        size: buf.length,
        storage_path: outPath
      };
    }
  }

  if (!fileSaved) return reply.code(400).send({ ok: false, error: "Missing file" });

  const docId = nanoid(12);
  const text = await extractText(fileSaved.storage_path, fileSaved.mime, fileSaved.filename);

  await pool.query(
    `INSERT INTO documents (id, owner_id, scope, conversation_id, filename, mime_type, size_bytes, storage_path, text_content)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
    [docId, null, "kb", null, fileSaved.filename, fileSaved.mime, fileSaved.size, fileSaved.storage_path, text || ""]
  );

  await audit(admin, "kb.upload", { docId, filename: fileSaved.filename, size: fileSaved.size });

  // index immediately
  const r = await indexDocument(docId);
  return { ok: true, docId, indexed: true, addedChunks: r?.addedChunks || 0 };
});
// Chat conversations
app.post("/api/chat/conversations", async (req, reply) => {
  const u = await requireAuth(req, reply);
  if (!u) return;
  const { title } = req.body || {};
  const t = String(title || "Nova conversa").trim();
  const id = nanoid(12);
  await pool.query("INSERT INTO conversations (id, owner_id, title) VALUES ($1,$2,$3)", [id, u.id, t]);
  await audit(u, "chat.conversation.create", { id, title: t });
  return { ok: true, conversation: { id, title: t } };
});

app.get("/api/chat/conversations", async (req, reply) => {
  const u = await requireApproved(req, reply);
  if (!u) return;
  const r = await pool.query("SELECT id,title,created_at FROM conversations WHERE owner_id=$1 ORDER BY created_at DESC LIMIT 100", [u.id]);
  return { ok: true, conversations: r.rows };
});

app.get("/api/chat/conversations/:id", async (req, reply) => {
  const u = await requireApproved(req, reply);
  if (!u) return;
  const id = req.params.id;
  const own = await pool.query("SELECT 1 FROM conversations WHERE id=$1 AND owner_id=$2", [id, u.id]);
  if (!own.rowCount) return reply.code(404).send({ ok: false, error: "Not found" });
  const r = await pool.query("SELECT id,role,content,created_at FROM messages WHERE conversation_id=$1 ORDER BY created_at ASC LIMIT 300", [id]);
  return { ok: true, messages: r.rows };
});

// Send message (LLM + RAG)
app.post("/api/chat/send", async (req, reply) => {
  const u = await requireApproved(req, reply);
  if (!u) return;

  const { conversationId, message } = req.body || {};
  const cid = String(conversationId || "").trim();
  const m = String(message || "").trim();
  if (!cid || !m) return reply.code(400).send({ ok: false, error: "Missing conversationId/message" });

  // ownership
  const own = await pool.query("SELECT 1 FROM conversations WHERE id=$1 AND owner_id=$2", [cid, u.id]);
  if (!own.rowCount) return reply.code(404).send({ ok: false, error: "Conversation not found" });

  const apiKey = await getOpenAIKey();
  if (!apiKey) return reply.code(503).send({ ok: false, error: "OpenAI key not configured. Set in /admin." });

  // persist user message
  await pool.query("INSERT INTO messages (id,conversation_id,role,content) VALUES ($1,$2,$3,$4)",
    [nanoid(12), cid, "user", m]);

  // retrieve KB snippets (global + user) + chat docs
  const kbSnips = await ragRetrieve({ pool, apiKey, query: m, ownerId: u.id, scope: "kb", k: 6, embedModel: DEFAULT_EMBED_MODEL });
  const chatSnips = await ragRetrieve({ pool, apiKey, query: m, ownerId: u.id, scope: "chat", k: 4, embedModel: DEFAULT_EMBED_MODEL });

  const context = buildContext([...kbSnips, ...chatSnips]);
  const system = `Você é o ORKIO. Responda com clareza, objetividade e governança. Use o contexto quando relevante. Se não houver contexto suficiente, peça mais informações.`;
  const userPrompt = context
    ? `Contexto (RAG):\n${context}\n\nPergunta do usuário:\n${m}`
    : m;

  const replyText = await chatCompletion(apiKey, [
    { role: "system", content: system },
    { role: "user", content: userPrompt }
  ], DEFAULT_CHAT_MODEL);

  await pool.query("INSERT INTO messages (id,conversation_id,role,content) VALUES ($1,$2,$3,$4)",
    [nanoid(12), cid, "assistant", replyText]);

  await audit(u, "chat.send", { conversationId: cid, ragKb: kbSnips.length, ragChat: chatSnips.length });

  return { ok: true, answer: replyText, citations: [...kbSnips, ...chatSnips].map(s => ({ filename: s.filename, chunkIndex: s.chunkIndex })) };
});

// Upload endpoint (chat/kb)
app.post("/api/files/upload", async (req, reply) => {
  const u = await requireApproved(req, reply);
  if (!u) return;

  await fs.mkdir(FILES_DIR, { recursive: true });

  const parts = req.parts();
  let meta = { scope: null, conversationId: null };
  let fileSaved = null;

  for await (const part of parts) {
    if (part.type === "file") {
      const id = nanoid(12);
      const safeName = String(part.filename || "upload.bin").replace(/[^a-zA-Z0-9._-]/g, "_");
      const outPath = path.join(FILES_DIR, `${id}__${safeName}`);
      const buffers = [];
      for await (const chunk of part.file) buffers.push(chunk);
      const buf = Buffer.concat(buffers);
      await fs.writeFile(outPath, buf);

      fileSaved = {
        id,
        filename: safeName,
        mime: part.mimetype || "application/octet-stream",
        size: buf.length,
        storage_path: outPath
      };
    } else {
      // fields
      if (part.fieldname === "scope") meta.scope = String(part.value || "").trim();
      if (part.fieldname === "conversationId") meta.conversationId = String(part.value || "").trim();
    }
  }

  if (!fileSaved) return reply.code(400).send({ ok: false, error: "Missing file" });
  if (!["chat","kb"].includes(meta.scope)) return reply.code(400).send({ ok: false, error: "scope must be chat|kb" });

  if (meta.scope === "chat" && !meta.conversationId) return reply.code(400).send({ ok: false, error: "conversationId required for chat scope" });

  // validate conversation ownership if chat
  if (meta.scope === "chat") {
    const own = await pool.query("SELECT 1 FROM conversations WHERE id=$1 AND owner_id=$2", [meta.conversationId, u.id]);
    if (!own.rowCount) return reply.code(404).send({ ok: false, error: "Conversation not found" });
  }

  const ownerId = meta.scope === "kb" ? null : u.id;
  const docId = nanoid(12);

  // extract text (best effort)
  const text = await extractText(fileSaved.storage_path, fileSaved.mime, fileSaved.filename);
  await pool.query(
    `INSERT INTO documents (id, owner_id, scope, conversation_id, filename, mime_type, size_bytes, storage_path, text_content)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
    [docId, ownerId, meta.scope, meta.conversationId || null, fileSaved.filename, fileSaved.mime, fileSaved.size, fileSaved.storage_path, text || null]
  );

  await audit(u, "file.upload", { docId, scope: meta.scope, filename: fileSaved.filename, size: fileSaved.size });

  // auto-index if OpenAI key exists and text is present
  const apiKey = await getOpenAIKey();
  let indexed = false;
  let addedChunks = 0;
  if (apiKey && text && text.trim().length > 40) {
    const res = await indexDocument({ pool, apiKey, docId, text, embedModel: DEFAULT_EMBED_MODEL });
    indexed = true;
    addedChunks = res.added;
    await audit(u, "doc.index.auto", { docId, addedChunks });
  }

  return { ok: true, docId, indexed, addedChunks };
});

// Manual re-index (admin)
app.post("/api/kb/index/:docId", async (req, reply) => {
  const u = await requireRole(["admin","superadmin"])(req, reply);
  if (!u) return;
  const docId = req.params.docId;
  const r = await pool.query("SELECT id, scope, text_content FROM documents WHERE id=$1", [docId]);
  const doc = r.rows[0];
  if (!doc) return reply.code(404).send({ ok: false, error: "Doc not found" });

  const apiKey = await getOpenAIKey();
  if (!apiKey) return reply.code(503).send({ ok: false, error: "OpenAI key not configured" });
  if (!doc.text_content) return reply.code(400).send({ ok: false, error: "No extracted text to index" });

  const res = await indexDocument({ pool, apiKey, docId, text: doc.text_content, embedModel: DEFAULT_EMBED_MODEL });
  await audit(u, "doc.index.manual", { docId, addedChunks: res.added });
  return { ok: true, addedChunks: res.added };
});

// boot
async function boot() {
  await fs.mkdir(FILES_DIR, { recursive: true });
  await migrate(pool);
  await upsertMasterAdmins();
  app.log.info("DB migrated & ready.");
}

boot()
  .then(() => app.listen({ port: PORT, host: "0.0.0.0" }))
  .then(() => app.log.info(`ORKIO Backend running on :${PORT}`))
  .catch((err) => {
    app.log.error(err);
    process.exit(1);
  });