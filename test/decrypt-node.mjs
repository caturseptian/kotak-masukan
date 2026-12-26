// Menjalankan public/decrypt.js (kode yang sama dengan halaman baca) di Node.
// pakai: node test/decrypt-node.mjs <kode-baca> <berkas-jawaban-api-read.json> <public-key-base64>
// Keluaran: JSON {count, failed, submissions}.
import { readFileSync } from "node:fs";
import { openSubmissions } from "../public/decrypt.js";
if (process.argv.length !== 5) {
  console.error("pakai: node test/decrypt-node.mjs <kode-baca> <jawaban.json> <public-key-base64>");
  process.exit(2);
}
const data = JSON.parse(readFileSync(process.argv[3], "utf8"));
try {
  const opened = await openSubmissions(process.argv[2], data.encryptedKey, data.payloads, process.argv[4]);
  process.stdout.write(JSON.stringify({ count: opened.submissions.length, failed: opened.failed, submissions: opened.submissions }));
} catch (error) {
  process.stdout.write(JSON.stringify({ error: error.message }));
  process.exit(1);
}
