// Menjalankan public/encrypt.js (kode yang sama dengan browser) di Node.
// pakai: node test/encrypt-node.mjs <public-key-base64> <plaintext>
import { encrypt } from "../public/encrypt.js";
if (process.argv.length !== 4) {
  console.error("pakai: node test/encrypt-node.mjs <public-key-base64> <plaintext>");
  process.exit(2);
}
process.stdout.write(JSON.stringify(await encrypt(process.argv[3], process.argv[2])));
