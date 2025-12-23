import fs from "fs/promises";
import path from "path";
import pdfParse from "pdf-parse";
import mammoth from "mammoth";

export async function extractText(filePath, mime, filename) {
  const ext = (path.extname(filename || "") || "").toLowerCase();
  const buf = await fs.readFile(filePath);

  // TXT/MD
  if (mime.startsWith("text/") || ext === ".txt" || ext === ".md") {
    return buf.toString("utf8");
  }

  // PDF
  if (mime === "application/pdf" || ext === ".pdf") {
    const data = await pdfParse(buf);
    return data.text || "";
  }

  // DOCX
  if (mime === "application/vnd.openxmlformats-officedocument.wordprocessingml.document" || ext === ".docx") {
    const res = await mammoth.extractRawText({ buffer: buf });
    return res.value || "";
  }

  // fallback
  return "";
}
