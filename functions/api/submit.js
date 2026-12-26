// POST /api/submit
//
// Menerima satu isian yang sudah di-encrypt di browser lalu menyimpannya ke D1.
//
// Yang disimpan HANYA: id acak (UUID v4) dan ciphertext.
// Yang TIDAK disimpan dan TIDAK di-log: IP, jam kirim, user agent, cookie, kode isi.
// Function ini tidak memanggil console.log sama sekali.
//
// Kode isi: satu kode yang sama untuk semua pengisi, dibagikan di grup. Browser mengubahnya
// menjadi fill token = hex(PBKDF2-SHA256(kode isi, fill_token_salt, 600.000)) dan hanya
// mengirim token itu di header X-Fill-Token. Server hanya memegang SHA-256(fill token)
// di tabel settings (hasil /setup.html). Kode isi tidak pernah sampai ke server.

const RESPONSE_HEADERS = {
  "Cache-Control": "no-store",
  "Content-Type": "text/plain; charset=utf-8",
};

const BASE64_PATTERN = /^[A-Za-z0-9+/]+={0,2}$/;

export async function onRequestPost(context) {
  const request = context.request;
  const env = context.env;

  if (typeof env.CLOSES_AT !== "string" || Number.isNaN(Date.parse(env.CLOSES_AT))) {
    return new Response("Server belum dikonfigurasi.", { status: 500, headers: RESPONSE_HEADERS });
  }
  const maxSubmissions = Number.parseInt(env.MAX_SUBMISSIONS, 10);
  if (!Number.isInteger(maxSubmissions) || maxSubmissions < 1) {
    return new Response("Server belum dikonfigurasi.", { status: 500, headers: RESPONSE_HEADERS });
  }

  if (Date.now() > Date.parse(env.CLOSES_AT)) {
    return new Response("Pengisian sudah ditutup.", { status: 410, headers: RESPONSE_HEADERS });
  }

  const settings = await env.DB.prepare("SELECT fill_token_sha256 FROM settings WHERE id = 1").first();
  if (settings === null || typeof settings.fill_token_sha256 !== "string" || !/^[0-9a-f]{64}$/.test(settings.fill_token_sha256)) {
    return new Response("Kotak masukan belum di-setup.", { status: 503, headers: RESPONSE_HEADERS });
  }

  // Fill token dibandingkan lewat hash SHA-256, constant-time.
  const fillToken = request.headers.get("X-Fill-Token");
  if (fillToken === null || !/^[0-9a-f]{64}$/.test(fillToken)) {
    return new Response("Kode isi salah.", { status: 403, headers: RESPONSE_HEADERS });
  }
  const givenHash = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(fillToken)));
  const expectedHash = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    expectedHash[i] = Number.parseInt(settings.fill_token_sha256.slice(i * 2, i * 2 + 2), 16);
  }
  let diff = 0;
  for (let i = 0; i < 32; i++) {
    diff |= givenHash[i] ^ expectedHash[i];
  }
  if (diff !== 0) {
    return new Response("Kode isi salah.", { status: 403, headers: RESPONSE_HEADERS });
  }

  const contentType = request.headers.get("Content-Type");
  if (contentType === null || contentType.split(";")[0].trim().toLowerCase() !== "application/json") {
    return new Response("Format kiriman salah.", { status: 415, headers: RESPONSE_HEADERS });
  }

  const body = await request.text();
  if (body.length > 110000) {
    return new Response("Isian terlalu panjang.", { status: 413, headers: RESPONSE_HEADERS });
  }

  let data;
  try {
    data = JSON.parse(body);
  } catch {
    return new Response("Format kiriman salah.", { status: 400, headers: RESPONSE_HEADERS });
  }

  // Bentuk wajib persis: {"v":1,"epk":"...","iv":"...","ct":"..."}.
  if (data === null || typeof data !== "object" || Array.isArray(data)) {
    return new Response("Format kiriman salah.", { status: 400, headers: RESPONSE_HEADERS });
  }
  if (Object.keys(data).sort().join(",") !== "ct,epk,iv,v") {
    return new Response("Format kiriman salah.", { status: 400, headers: RESPONSE_HEADERS });
  }
  if (data.v !== 1) {
    return new Response("Format kiriman salah.", { status: 400, headers: RESPONSE_HEADERS });
  }
  // epk = 65 byte -> 88 karakter base64; iv = 12 byte -> 16 karakter base64.
  if (typeof data.epk !== "string" || data.epk.length !== 88 || !BASE64_PATTERN.test(data.epk)) {
    return new Response("Format kiriman salah.", { status: 400, headers: RESPONSE_HEADERS });
  }
  if (typeof data.iv !== "string" || data.iv.length !== 16 || !BASE64_PATTERN.test(data.iv)) {
    return new Response("Format kiriman salah.", { status: 400, headers: RESPONSE_HEADERS });
  }
  // ct = kelipatan 1024 byte + 16 byte tag GCM; minimal 1040 byte -> 1388 karakter base64.
  if (typeof data.ct !== "string" || data.ct.length < 1388 || data.ct.length > 100000 || !BASE64_PATTERN.test(data.ct)) {
    return new Response("Format kiriman salah.", { status: 400, headers: RESPONSE_HEADERS });
  }

  const count = await env.DB.prepare("SELECT COUNT(*) AS total FROM submissions").first("total");
  if (typeof count !== "number" || count >= maxSubmissions) {
    return new Response("Kotak masukan sudah penuh.", { status: 507, headers: RESPONSE_HEADERS });
  }

  // Yang disimpan disusun ulang dari field yang sudah divalidasi, bukan body mentah.
  const payload = JSON.stringify({ v: 1, epk: data.epk, iv: data.iv, ct: data.ct });
  await env.DB.prepare("INSERT INTO submissions (id, payload) VALUES (?1, ?2)")
    .bind(crypto.randomUUID(), payload)
    .run();

  return new Response(null, { status: 204, headers: { "Cache-Control": "no-store" } });
}

// Method selain POST ditolak; tanpa ini GET jatuh ke halaman statis.
export async function onRequest() {
  return new Response("Method tidak diizinkan.", {
    status: 405,
    headers: { "Cache-Control": "no-store", "Content-Type": "text/plain; charset=utf-8", Allow: "POST" },
  });
}
