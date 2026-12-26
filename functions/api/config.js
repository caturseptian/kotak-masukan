// GET /api/config
//
// Nilai publik untuk halaman isi dan baca: status setup, batas waktu, public key, dan
// salt PBKDF2. Tidak mengembalikan hash token, private key terenkripsi, atau jumlah isian.

export async function onRequestGet(context) {
  const env = context.env;
  const headers = { "Cache-Control": "no-store", "Content-Type": "application/json; charset=utf-8" };
  if (typeof env.CLOSES_AT !== "string" || Number.isNaN(Date.parse(env.CLOSES_AT))) {
    return new Response(JSON.stringify({ error: "Server belum dikonfigurasi." }), { status: 500, headers: headers });
  }
  const row = await env.DB.prepare("SELECT public_key, fill_token_salt, read_token_salt FROM settings WHERE id = 1").first();
  return new Response(
    JSON.stringify({
      configured: row !== null,
      closesAt: env.CLOSES_AT,
      closed: Date.now() > Date.parse(env.CLOSES_AT),
      publicKey: row === null ? null : row.public_key,
      fillTokenSalt: row === null ? null : row.fill_token_salt,
      readTokenSalt: row === null ? null : row.read_token_salt,
    }),
    { status: 200, headers: headers },
  );
}

export async function onRequest() {
  return new Response("Method tidak diizinkan.", {
    status: 405,
    headers: { "Cache-Control": "no-store", "Content-Type": "text/plain; charset=utf-8", Allow: "GET" },
  });
}
