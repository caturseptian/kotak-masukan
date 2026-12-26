// POST /api/setup
//
// Menyimpan hasil setup dari /setup.html ke tabel settings, SEKALI saja.
// Wajib header X-Setup-Token yang SHA-256-nya sama dengan secret SETUP_TOKEN_SHA256.
// Sesudah baris settings ada, endpoint ini selalu menolak (409), apa pun token-nya.
//
// Body (JSON, bentuk persis): publicKey, fillTokenSalt, fillTokenSha256, readTokenSalt,
// readTokenSha256, encryptedPrivateKey. Kode isi dan kode baca tidak pernah dikirim.
// Function ini tidak memanggil console.log sama sekali.

const RESPONSE_HEADERS = {
  "Cache-Control": "no-store",
  "Content-Type": "text/plain; charset=utf-8",
};

const BASE64_PATTERN = /^[A-Za-z0-9+/]+={0,2}$/;
const HEX64_PATTERN = /^[0-9a-f]{64}$/;

export async function onRequestPost(context) {
  const request = context.request;
  const env = context.env;

  if (typeof env.SETUP_TOKEN_SHA256 !== "string" || !HEX64_PATTERN.test(env.SETUP_TOKEN_SHA256)) {
    return new Response("Server belum dikonfigurasi.", { status: 500, headers: RESPONSE_HEADERS });
  }

  const existing = await env.DB.prepare("SELECT id FROM settings WHERE id = 1").first();
  if (existing !== null) {
    return new Response("Setup sudah pernah dilakukan dan tidak bisa diulang.", { status: 409, headers: RESPONSE_HEADERS });
  }

  // Setup token dibandingkan lewat hash SHA-256, constant-time.
  const setupToken = request.headers.get("X-Setup-Token");
  if (setupToken === null || setupToken.length < 1 || setupToken.length > 200) {
    return new Response("Setup token salah.", { status: 403, headers: RESPONSE_HEADERS });
  }
  const givenHash = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(setupToken)));
  const expectedHash = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    expectedHash[i] = Number.parseInt(env.SETUP_TOKEN_SHA256.slice(i * 2, i * 2 + 2), 16);
  }
  let diff = 0;
  for (let i = 0; i < 32; i++) {
    diff |= givenHash[i] ^ expectedHash[i];
  }
  if (diff !== 0) {
    return new Response("Setup token salah.", { status: 403, headers: RESPONSE_HEADERS });
  }

  const contentType = request.headers.get("Content-Type");
  if (contentType === null || contentType.split(";")[0].trim().toLowerCase() !== "application/json") {
    return new Response("Format kiriman salah.", { status: 415, headers: RESPONSE_HEADERS });
  }
  const body = await request.text();
  if (body.length > 10000) {
    return new Response("Kiriman terlalu besar.", { status: 413, headers: RESPONSE_HEADERS });
  }
  let data;
  try {
    data = JSON.parse(body);
  } catch {
    return new Response("Format kiriman salah.", { status: 400, headers: RESPONSE_HEADERS });
  }
  if (
    data === null ||
    typeof data !== "object" ||
    Array.isArray(data) ||
    Object.keys(data).sort().join(",") !==
      "encryptedPrivateKey,fillTokenSalt,fillTokenSha256,publicKey,readTokenSalt,readTokenSha256"
  ) {
    return new Response("Format kiriman salah.", { status: 400, headers: RESPONSE_HEADERS });
  }
  // public key P-256 uncompressed = 65 byte -> 88 karakter base64, awalan 0x04 -> "B".
  if (typeof data.publicKey !== "string" || data.publicKey.length !== 88 || data.publicKey[0] !== "B" || !BASE64_PATTERN.test(data.publicKey)) {
    return new Response("Format kiriman salah.", { status: 400, headers: RESPONSE_HEADERS });
  }
  for (const salt of [data.fillTokenSalt, data.readTokenSalt]) {
    if (typeof salt !== "string" || salt.length !== 24 || !BASE64_PATTERN.test(salt)) {
      return new Response("Format kiriman salah.", { status: 400, headers: RESPONSE_HEADERS });
    }
  }
  if (data.fillTokenSalt === data.readTokenSalt) {
    return new Response("Format kiriman salah.", { status: 400, headers: RESPONSE_HEADERS });
  }
  for (const hash of [data.fillTokenSha256, data.readTokenSha256]) {
    if (typeof hash !== "string" || !HEX64_PATTERN.test(hash)) {
      return new Response("Format kiriman salah.", { status: 400, headers: RESPONSE_HEADERS });
    }
  }
  if (typeof data.encryptedPrivateKey !== "string" || data.encryptedPrivateKey.length > 2000) {
    return new Response("Format kiriman salah.", { status: 400, headers: RESPONSE_HEADERS });
  }
  let keyFile;
  try {
    keyFile = JSON.parse(data.encryptedPrivateKey);
  } catch {
    return new Response("Format kiriman salah.", { status: 400, headers: RESPONSE_HEADERS });
  }
  if (
    keyFile === null ||
    typeof keyFile !== "object" ||
    Array.isArray(keyFile) ||
    Object.keys(keyFile).sort().join(",") !== "ct,iterations,iv,kdf,salt,v" ||
    keyFile.v !== 2 ||
    keyFile.kdf !== "pbkdf2-sha256" ||
    keyFile.iterations !== 600000 ||
    typeof keyFile.salt !== "string" || keyFile.salt.length !== 24 || !BASE64_PATTERN.test(keyFile.salt) ||
    typeof keyFile.iv !== "string" || keyFile.iv.length !== 16 || !BASE64_PATTERN.test(keyFile.iv) ||
    typeof keyFile.ct !== "string" || keyFile.ct.length < 100 || keyFile.ct.length > 1000 || !BASE64_PATTERN.test(keyFile.ct)
  ) {
    return new Response("Format kiriman salah.", { status: 400, headers: RESPONSE_HEADERS });
  }

  // INSERT dengan id = 1: bila dua setup berjalan bersamaan, yang kedua gagal karena
  // PRIMARY KEY, jadi baris yang sudah ada tidak pernah tertimpa.
  try {
    await env.DB.prepare(
      "INSERT INTO settings (id, public_key, fill_token_salt, fill_token_sha256, read_token_salt, read_token_sha256, encrypted_private_key) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6)",
    )
      .bind(data.publicKey, data.fillTokenSalt, data.fillTokenSha256, data.readTokenSalt, data.readTokenSha256, data.encryptedPrivateKey)
      .run();
  } catch {
    return new Response("Setup sudah pernah dilakukan dan tidak bisa diulang.", { status: 409, headers: RESPONSE_HEADERS });
  }

  return new Response(null, { status: 204, headers: { "Cache-Control": "no-store" } });
}

export async function onRequest() {
  return new Response("Method tidak diizinkan.", {
    status: 405,
    headers: { "Cache-Control": "no-store", "Content-Type": "text/plain; charset=utf-8", Allow: "POST" },
  });
}
