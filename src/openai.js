export async function openaiRequest(apiKey, path, payload) {
  const res = await fetch(`https://api.openai.com/v1${path}`, {
    method: "POST",
    headers: {
      "Authorization": `Bearer ${apiKey}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify(payload)
  });

  const contentType = res.headers.get("content-type") || "";
  const body = contentType.includes("application/json") ? await res.json() : await res.text();

  if (!res.ok) {
    const msg = contentType.includes("application/json")
      ? (body?.error?.message || JSON.stringify(body))
      : String(body).slice(0, 400);
    throw new Error(`OpenAI HTTP ${res.status}: ${msg}`);
  }
  return body;
}

export async function embedText(apiKey, text, model = "text-embedding-3-small") {
  const out = await openaiRequest(apiKey, "/embeddings", {
    model,
    input: text
  });
  const v = out?.data?.[0]?.embedding;
  if (!Array.isArray(v)) throw new Error("Embedding inválido");
  return v;
}

export async function chatCompletion(apiKey, messages, model = "gpt-4o-mini") {
  const out = await openaiRequest(apiKey, "/chat/completions", {
    model,
    messages,
    temperature: 0.3
  });
  const t = out?.choices?.[0]?.message?.content ?? "";
  return String(t);
}
