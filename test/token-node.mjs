// Token dari public/decrypt.js (sama dengan halaman isi dan baca).
// pakai: node test/token-node.mjs <kode> <salt-base64>
import { deriveToken } from "../public/decrypt.js";
process.stdout.write(await deriveToken(process.argv[2], process.argv[3]));
