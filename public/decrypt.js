// Decrypt isian di browser Tian dengan kode baca. Semua berjalan di browser;
// kode baca, unwrap key, private key, dan plaintext tidak pernah dikirim ke server.
//
// Pasangan dari public/keygen.js (setup) dan public/encrypt.js (isi).

export const PBKDF2_ITERATIONS = 600000;

export const ASPECTS = ["communication", "direction", "incident_response", "openness", "technical", "leadership", "attitude"];

const BASE64_PATTERN = /^[A-Za-z0-9+/]+={0,2}$/;

// Token = hex(PBKDF2-SHA256(kode, salt, 600.000, 256 bit)). Dipakai untuk kode isi
// (fill token) dan kode baca (read token). Server hanya menyimpan SHA-256(token hex).
export async function deriveToken(code, saltBase64) {
  if (typeof code !== "string" || code.length === 0) {
    throw new TypeError("kode wajib diisi");
  }
  if (typeof saltBase64 !== "string" || saltBase64.length !== 24 || !BASE64_PATTERN.test(saltBase64)) {
    throw new TypeError("salt wajib base64 16 byte");
  }
  const salt = Uint8Array.from(atob(saltBase64), (c) => c.charCodeAt(0));
  const material = await crypto.subtle.importKey("raw", new TextEncoder().encode(code), "PBKDF2", false, ["deriveBits"]);
  const bits = new Uint8Array(
    await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: salt, iterations: PBKDF2_ITERATIONS }, material, 256),
  );
  return Array.from(bits, (b) => b.toString(16).padStart(2, "0")).join("");
}

// Membuka private key dengan kode baca, lalu decrypt setiap payload.
// Hasil: { submissions: [...], failed: N }. Melempar Error("kode baca salah") bila
// private key tidak bisa dibuka.
export async function openSubmissions(readCode, encryptedKeyJson, payloads, publicKeyBase64) {
  if (typeof readCode !== "string" || readCode.length === 0) {
    throw new TypeError("kode baca wajib diisi");
  }
  if (!Array.isArray(payloads)) {
    throw new TypeError("payloads wajib array");
  }

  const keyFile = JSON.parse(encryptedKeyJson);
  if (
    keyFile === null ||
    typeof keyFile !== "object" ||
    Object.keys(keyFile).sort().join(",") !== "ct,iterations,iv,kdf,salt,v" ||
    keyFile.v !== 2 ||
    keyFile.kdf !== "pbkdf2-sha256" ||
    keyFile.iterations !== PBKDF2_ITERATIONS ||
    typeof keyFile.salt !== "string" || keyFile.salt.length !== 24 || !BASE64_PATTERN.test(keyFile.salt) ||
    typeof keyFile.iv !== "string" || keyFile.iv.length !== 16 || !BASE64_PATTERN.test(keyFile.iv) ||
    typeof keyFile.ct !== "string" || !BASE64_PATTERN.test(keyFile.ct)
  ) {
    throw new Error("format private key tidak dikenal");
  }

  const recipientRaw = Uint8Array.from(atob(publicKeyBase64), (c) => c.charCodeAt(0));
  if (recipientRaw.length !== 65 || recipientRaw[0] !== 0x04) {
    throw new Error("public key tidak valid");
  }

  const material = await crypto.subtle.importKey("raw", new TextEncoder().encode(readCode), "PBKDF2", false, ["deriveKey"]);
  const unwrapKey = await crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      salt: Uint8Array.from(atob(keyFile.salt), (c) => c.charCodeAt(0)),
      iterations: PBKDF2_ITERATIONS,
    },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"],
  );

  let pkcs8;
  try {
    pkcs8 = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: Uint8Array.from(atob(keyFile.iv), (c) => c.charCodeAt(0)) },
      unwrapKey,
      Uint8Array.from(atob(keyFile.ct), (c) => c.charCodeAt(0)),
    );
  } catch {
    throw new Error("kode baca salah");
  }
  const privateKey = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);

  const submissions = [];
  let failed = 0;
  for (const payloadText of payloads) {
    try {
      const payload = JSON.parse(payloadText);
      if (
        payload === null ||
        typeof payload !== "object" ||
        Object.keys(payload).sort().join(",") !== "ct,epk,iv,v" ||
        payload.v !== 1 ||
        typeof payload.epk !== "string" || payload.epk.length !== 88 || !BASE64_PATTERN.test(payload.epk) ||
        typeof payload.iv !== "string" || payload.iv.length !== 16 || !BASE64_PATTERN.test(payload.iv) ||
        typeof payload.ct !== "string" || !BASE64_PATTERN.test(payload.ct)
      ) {
        failed++;
        continue;
      }
      const ephemeralRaw = Uint8Array.from(atob(payload.epk), (c) => c.charCodeAt(0));
      const ephemeralKey = await crypto.subtle.importKey("raw", ephemeralRaw, { name: "ECDH", namedCurve: "P-256" }, false, []);
      const sharedSecret = await crypto.subtle.deriveBits({ name: "ECDH", public: ephemeralKey }, privateKey, 256);
      const hkdfKey = await crypto.subtle.importKey("raw", sharedSecret, "HKDF", false, ["deriveKey"]);
      const salt = new Uint8Array(130);
      salt.set(ephemeralRaw, 0);
      salt.set(recipientRaw, 65);
      const aesKey = await crypto.subtle.deriveKey(
        { name: "HKDF", hash: "SHA-256", salt: salt, info: new TextEncoder().encode("kotak-masukan v1") },
        hkdfKey,
        { name: "AES-GCM", length: 256 },
        false,
        ["decrypt"],
      );
      const plaintext = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: Uint8Array.from(atob(payload.iv), (c) => c.charCodeAt(0)) },
        aesKey,
        Uint8Array.from(atob(payload.ct), (c) => c.charCodeAt(0)),
      );
      // Padding spasi di akhir aman untuk JSON.parse.
      const submission = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plaintext));

      // Bentuk wajib persis sama dengan yang dikirim public/app.js.
      if (
        submission === null ||
        typeof submission !== "object" ||
        Object.keys(submission).sort().join(",") !== "change,keep,other,ratings" ||
        typeof submission.keep !== "string" ||
        typeof submission.change !== "string" ||
        typeof submission.other !== "string" ||
        submission.ratings === null ||
        typeof submission.ratings !== "object" ||
        Object.keys(submission.ratings).sort().join(",") !== [...ASPECTS].sort().join(",") ||
        !ASPECTS.every((a) => submission.ratings[a] === null || (Number.isInteger(submission.ratings[a]) && submission.ratings[a] >= 1 && submission.ratings[a] <= 5))
      ) {
        failed++;
        continue;
      }
      submissions.push(submission);
    } catch {
      failed++;
    }
  }

  // Fisher-Yates dengan crypto.getRandomValues: urutan tampil tidak mengikuti database.
  for (let i = submissions.length - 1; i > 0; i--) {
    const random = new Uint32Array(1);
    const limit = Math.floor(0x100000000 / (i + 1)) * (i + 1);
    do {
      crypto.getRandomValues(random);
    } while (random[0] >= limit);
    const j = random[0] % (i + 1);
    const temp = submissions[i];
    submissions[i] = submissions[j];
    submissions[j] = temp;
  }

  return { submissions: submissions, failed: failed };
}
