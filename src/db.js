import pg from "pg";

export function createPool(databaseUrl) {
  if (!databaseUrl) throw new Error("DATABASE_URL ausente");
  return new pg.Pool({ connectionString: databaseUrl, max: 10 });
}

async function isVectorAvailable(pool) {
  try {
    const r = await pool.query("SELECT 1 FROM pg_extension WHERE extname='vector' LIMIT 1");
    return r.rowCount > 0;
  } catch {
    return false;
  }
}

export async function migrate(pool) {
  // Ensure core tables exist. pgvector is OPTIONAL.
  // We always create a chunks table with embedding_json (JSONB), and if pgvector exists we add the vector column.
  let vectorOk = false;
  try {
    await pool.query(`CREATE EXTENSION IF NOT EXISTS vector;`);
    vectorOk = await isVectorAvailable(pool);
  } catch {
    vectorOk = await isVectorAvailable(pool);
  }

  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      name TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user',
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
  `);

  await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'pending';`);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY,
      value_enc TEXT NOT NULL,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS audit_logs (
      id TEXT PRIMARY KEY,
      ts TIMESTAMPTZ NOT NULL DEFAULT now(),
      actor_id TEXT,
      actor_email TEXT,
      actor_role TEXT,
      action TEXT NOT NULL,
      meta JSONB NOT NULL DEFAULT '{}'::jsonb
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS conversations (
      id TEXT PRIMARY KEY,
      owner_id TEXT,
      title TEXT NOT NULL DEFAULT '',
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS messages (
      id TEXT PRIMARY KEY,
      conversation_id TEXT NOT NULL,
      role TEXT NOT NULL,
      content TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS documents (
      id TEXT PRIMARY KEY,
      owner_id TEXT,
      scope TEXT NOT NULL DEFAULT 'kb',
      filename TEXT NOT NULL,
      mime TEXT NOT NULL,
      size_bytes INT NOT NULL,
      text_content TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
  `);

  // Chunks table: always has embedding_json. Vector column is added only if extension exists.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS chunks (
      id TEXT PRIMARY KEY,
      doc_id TEXT NOT NULL,
      chunk_index INT NOT NULL,
      content TEXT NOT NULL,
      embedding_json JSONB,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
  `);

  if (vectorOk) {
    try {
      await pool.query(`ALTER TABLE chunks ADD COLUMN IF NOT EXISTS embedding vector(1536);`);
      await pool.query(`CREATE INDEX IF NOT EXISTS idx_chunks_embedding ON chunks USING ivfflat (embedding vector_cosine_ops) WITH (lists = 100);`);
    } catch {
      // If vector column/index fails, keep going in JSONB fallback mode.
    }
  }

  await pool.query(`CREATE INDEX IF NOT EXISTS idx_chunks_doc ON chunks(doc_id);`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_docs_owner_scope ON documents(owner_id, scope);`);
}

export async function getVectorSupport(pool) {
  return await isVectorAvailable(pool);
}
