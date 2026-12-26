// POST /api/read
//
// Mengembalikan private key terenkripsi + semua ciphertext, HANYA bila read token benar
// dan pengisian sudah ditutup. Decrypt terjadi di browser Tian (public/decrypt.js);
// server tidak pernah menerima kode baca, unwrap key, atau plaintext.
//
// Read token = hex(PBKDF2-SHA256(kode baca, read_token_salt, 600.000)), dibuat di browser.
// Server hanya memegang SHA-256(read token) dan private key terenkripsi di tabel settings.
// Function ini tidak memanggil console.log sama sekali.

const RESPONSE_HEADERS = {
  "Cache-Control": "no-store",
  "Content-Type": "text/plain; charset=utf-8",
};

export async function onRequestPost(context) {
  const request = context.request;
  const env = context.env;

  if (typeof env.CLOSES_AT !== "string" || Number.isNaN(Date.parse(env.CLOSES_AT))) {
    return new Response("Server belum dikonfigurasi.", { status: 500, headers: RESPONSE_HEADERS });
  }
  const settings = await env.DB.prepare("SELECT read_token_sha256, encrypted_private_key FROM settings WHERE id = 1").first();
  if (
    settings === null ||
    typeof settings.read_token_sha256 !== "string" ||
    !/^[0-9a-f]{64}$/.test(settings.read_token_sha256) ||
    typeof settings.encrypted_private_key !== "string"
  ) {
    return new Response("Kotak masukan belum di-setup.", { status: 503, headers: RESPONSE_HEADERS });
  }

  // Read token dibandingkan lewat hash SHA-256, constant-time.
  const token = request.headers.get("X-Read-Token");
  if (token === null || !/^[0-9a-f]{64}$/.test(token)) {
    return new Response("Kode baca salah.", { status: 403, headers: RESPONSE_HEADERS });
  }
  const givenHash = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token)));
  const expectedHash = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    expectedHash[i] = Number.parseInt(settings.read_token_sha256.slice(i * 2, i * 2 + 2), 16);
  }
  let diff = 0;
  for (let i = 0; i < 32; i++) {
    diff |= givenHash[i] ^ expectedHash[i];
  }
  if (diff !== 0) {
    return new Response("Kode baca salah.", { status: 403, headers: RESPONSE_HEADERS });
  }

  // Sesuai janji di halaman isi: isian baru dibuka sesudah pengisian ditutup.
  if (Date.now() <= Date.parse(env.CLOSES_AT)) {
    return new Response("Kode baca benar, tapi isian baru bisa dibuka sesudah pengisian ditutup.", {
      status: 425,
      headers: RESPONSE_HEADERS,
    });
  }

  const rows = await env.DB.prepare("SELECT payload FROM submissions").all();
  if (!rows || !Array.isArray(rows.results)) {
    return new Response("Gagal membaca database.", { status: 500, headers: RESPONSE_HEADERS });
  }
  const payloads = rows.results.map((row) => row.payload).filter((p) => typeof p === "string");

  return new Response(JSON.stringify({ encryptedKey: settings.encrypted_private_key, payloads: payloads }), {
    status: 200,
    headers: { "Cache-Control": "no-store", "Content-Type": "application/json; charset=utf-8" },
  });
}

// Method selain POST ditolak; tanpa ini GET jatuh ke halaman statis.
export async function onRequest() {
  return new Response("Method tidak diizinkan.", {
    status: 405,
    headers: { "Cache-Control": "no-store", "Content-Type": "text/plain; charset=utf-8", Allow: "POST" },
  });
}
