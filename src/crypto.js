import crypto from "crypto";

function keyFromEnv(envKey) {
  // Accept base64 or plain; normalize to 32 bytes
  if (!envKey) envKey = "dev_unsafe_encryption_key_change_me";
  let buf;
  try {
    buf = Buffer.from(envKey, "base64");
    if (buf.length === 32) return buf;
  } catch {}
  const hash = crypto.createHash("sha256").update(String(envKey)).digest();
  return hash; // 32 bytes
}

export function encrypt(plaintext, envKey) {
  const key = keyFromEnv(envKey);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const enc = Buffer.concat([cipher.update(String(plaintext), "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  // format: base64(iv).base64(tag).base64(data)
  return `${iv.toString("base64")}.${tag.toString("base64")}.${enc.toString("base64")}`;
}

export function decrypt(ciphertext, envKey) {
  const key = keyFromEnv(envKey);
  const [ivB64, tagB64, dataB64] = String(ciphertext).split(".");
  if (!ivB64 || !tagB64 || !dataB64) throw new Error("ciphertext inválido");
  const iv = Buffer.from(ivB64, "base64");
  const tag = Buffer.from(tagB64, "base64");
  const data = Buffer.from(dataB64, "base64");
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag);
  const dec = Buffer.concat([decipher.update(data), decipher.final()]);
  return dec.toString("utf8");
}
