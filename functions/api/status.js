// GET /api/status
//
// Hanya mengembalikan batas waktu pengisian supaya halaman bisa menampilkannya.
// Tidak mengembalikan jumlah isian.

export async function onRequestGet(context) {
  const env = context.env;
  if (typeof env.CLOSES_AT !== "string" || Number.isNaN(Date.parse(env.CLOSES_AT))) {
    return new Response("Server belum dikonfigurasi.", { status: 500, headers: { "Cache-Control": "no-store" } });
  }
  return new Response(JSON.stringify({ closesAt: env.CLOSES_AT, closed: Date.now() > Date.parse(env.CLOSES_AT) }), {
    status: 200,
    headers: { "Cache-Control": "no-store", "Content-Type": "application/json; charset=utf-8" },
  });
}
