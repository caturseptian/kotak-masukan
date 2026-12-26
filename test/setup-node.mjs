// Menjalankan public/keygen.js (kode yang sama dengan /setup.html) di Node.
// pakai: node test/setup-node.mjs <kode-isi> <kode-baca>  -> JSON body untuk POST /api/setup
import { createSetupPayload } from "../public/keygen.js";
try {
  process.stdout.write(JSON.stringify(await createSetupPayload(process.argv[2], process.argv[3])));
} catch (error) {
  process.stdout.write(JSON.stringify({ error: error.message }));
  process.exit(1);
}
