// Encrypt isian di browser pengisi, sebelum dikirim ke server.
//
// Skema (versi 1, ECIES):
//   1. Browser membuat ephemeral key pair ECDH P-256 sekali pakai.
//   2. Shared secret = ECDH(ephemeral private key, public key Tian).
//   3. Key AES-256-GCM = HKDF-SHA256(shared secret,
//        salt = ephemeral public key || public key Tian,
//        info = "kotak-masukan v1").
//   4. Plaintext (JSON) diberi padding spasi sampai kelipatan 1024 byte, supaya
//      panjang tulisan asli tidak terlihat dari panjang ciphertext.
//
// Hanya pemegang private key Tian yang bisa decrypt. Server, Cloudflare, dan siapa
// pun yang melihat database hanya melihat ciphertext.
//
// Semua memakai WebCrypto bawaan browser; tidak ada library atau CDN luar.

export async function encrypt(plaintext, publicKeyBase64) {
  if (typeof plaintext !== "string") {
    throw new TypeError("plaintext wajib string");
  }
  if (typeof publicKeyBase64 !== "string" || publicKeyBase64.length !== 88) {
    throw new TypeError("public key wajib base64 65 byte (88 karakter)");
  }

  const recipientRaw = Uint8Array.from(atob(publicKeyBase64), (c) => c.charCodeAt(0));
  if (recipientRaw.length !== 65 || recipientRaw[0] !== 0x04) {
    throw new TypeError("public key wajib titik P-256 uncompressed (65 byte, awalan 0x04)");
  }

  const recipientKey = await crypto.subtle.importKey(
    "raw",
    recipientRaw,
    { name: "ECDH", namedCurve: "P-256" },
    false,
    [],
  );

  const ephemeral = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    false,
    ["deriveBits"],
  );
  const ephemeralRaw = new Uint8Array(await crypto.subtle.exportKey("raw", ephemeral.publicKey));

  const sharedSecret = await crypto.subtle.deriveBits(
    { name: "ECDH", public: recipientKey },
    ephemeral.privateKey,
    256,
  );

  const hkdfKey = await crypto.subtle.importKey("raw", sharedSecret, "HKDF", false, ["deriveKey"]);
  const salt = new Uint8Array(130);
  salt.set(ephemeralRaw, 0);
  salt.set(recipientRaw, 65);
  const aesKey = await crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: salt, info: new TextEncoder().encode("kotak-masukan v1") },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"],
  );

  const plaintextBytes = new TextEncoder().encode(plaintext);
  const paddedLength = Math.ceil((plaintextBytes.length + 1) / 1024) * 1024;
  const padded = new Uint8Array(paddedLength).fill(0x20);
  padded.set(plaintextBytes, 0);

  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: iv }, aesKey, padded));

  return {
    v: 1,
    epk: btoa(String.fromCharCode(...ephemeralRaw)),
    iv: btoa(String.fromCharCode(...iv)),
    ct: btoa(Array.from(ciphertext, (b) => String.fromCharCode(b)).join("")),
  };
}
