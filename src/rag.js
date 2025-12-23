import { embedText } from "./openai.js";
import { getVectorSupport } from "./db.js";

function chunkText(text, maxChars = 1200, overlap = 120) {
  const cleaned = String(text || "").replace(/\r/g, "").trim();
  if (!cleaned) return [];
  const paras = cleaned.split(/\n\n+/).map(s => s.trim()).filter(Boolean);
  const chunks = [];
  let cur = "";

  for (const p of paras) {
    if ((cur + "\n\n" + p).length > maxChars) {
      if (cur) chunks.push(cur);
      cur = p;
    } else {
      cur = cur ? (cur + "\n\n" + p) : p;
    }
  }
  if (cur) chunks.push(cur);

  // overlap
  if (overlap > 0 && chunks.length > 1) {
    const out = [];
    for (let i = 0; i < chunks.length; i++) {
      const prev = i > 0 ? chunks[i - 1] : "";
      const tail = prev ? prev.slice(Math.max(0, prev.length - overlap)) : "";
      out.push((tail ? (tail + "\n") : "") + chunks[i]);
    }
    return out;
  }
  return chunks;
}

function vectorLiteral(arr) {
  // Postgres vector literal: '[1,2,3]'
  return "[" + arr.map(n => Number(n).toFixed(8)).join(",") + "]";
}

export function cryptoRandomId() {
  const alphabet = "0123456789abcdefghijklmnopqrstuvwxyz";
  let out = "";
  for (let i=0;i<12;i++) out += alphabet[Math.floor(Math.random()*alphabet.length)];
  return out;
}

export async function indexDocument({ pool, apiKey, docId, text, embedModel = "text-embedding-3-small" }) {
  const chunks = chunkText(text);
  // clear previous
  await pool.query("DELETE FROM chunks WHERE doc_id=$1", [docId]);

  const vectorOk = await getVectorSupport(pool);

  let added = 0;
  for (let i = 0; i < chunks.length; i++) {
    const content = chunks[i];

    // If vector is available, store vector; otherwise store JSONB embedding for future use (optional) and do lexical fallback.
    if (vectorOk) {
      const emb = await embedText(apiKey, content, embedModel);
      const embLit = vectorLiteral(emb);
      await pool.query(
        "INSERT INTO chunks (id, doc_id, chunk_index, content, embedding, embedding_json) VALUES ($1,$2,$3,$4,$5::vector,$6::jsonb)",
        [cryptoRandomId(), docId, i, content, embLit, JSON.stringify(emb)]
      );
    } else {
      // Do not require embeddings in environments without pgvector.
      await pool.query(
        "INSERT INTO chunks (id, doc_id, chunk_index, content) VALUES ($1,$2,$3,$4)",
        [cryptoRandomId(), docId, i, content]
      );
    }
    added += 1;
  }
  return { added, vectorOk };
}

export async function ragRetrieve({ pool, apiKey, query, ownerId, scope = "kb", k = 6, embedModel = "text-embedding-3-small" }) {
  const vectorOk = await getVectorSupport(pool);

  if (vectorOk) {
    try {
      const qEmb = await embedText(apiKey, query, embedModel);
      const qLit = vectorLiteral(qEmb);

      const res = await pool.query(
        `
        SELECT c.doc_id, c.chunk_index, c.content, d.filename, d.scope, d.owner_id
        FROM chunks c
        JOIN documents d ON d.id = c.doc_id
        WHERE d.scope = $1
          AND (d.owner_id IS NULL OR d.owner_id = $2)
          AND c.embedding IS NOT NULL
        ORDER BY c.embedding <-> $3::vector
        LIMIT $4
        `,
        [scope, ownerId, qLit, k]
      );

      return res.rows.map(r => ({
        docId: r.doc_id,
        filename: r.filename,
        chunkIndex: r.chunk_index,
        content: r.content
      }));
    } catch {
      // fall through to lexical mode
    }
  }

  // Lexical fallback (no pgvector): simple ILIKE search ranked by occurrence count.
  const res = await pool.query(
    `
    SELECT c.doc_id, c.chunk_index, c.content, d.filename, d.scope, d.owner_id
    FROM chunks c
    JOIN documents d ON d.id = c.doc_id
    WHERE d.scope = $1
      AND (d.owner_id IS NULL OR d.owner_id = $2)
      AND c.content ILIKE '%' || $3 || '%'
    LIMIT $4
    `,
    [scope, ownerId, query, k]
  );

  return res.rows.map(r => ({
    docId: r.doc_id,
    filename: r.filename,
    chunkIndex: r.chunk_index,
    content: r.content
  }));
}

export function buildContext(snips) {
  if (!snips?.length) return "";
  return snips.map(s => `- [${s.filename}#${s.chunkIndex}] ${s.content}`).join("\n");
}


// Backward-compatible alias
export const ragIndex = indexDocument;
