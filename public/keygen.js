// Setup di browser Tian: membuat key pair dan bahan verifikasi dari kode isi dan kode baca.
// Kode isi, kode baca, unwrap key, dan private key polos tidak pernah keluar dari browser.
//
// Hasil createSetupPayload() dikirim ke POST /api/setup dan disimpan di tabel settings:
//   public_key             public key P-256 (uncompressed, base64), untuk encrypt isian
//   fill_token_salt        salt PBKDF2 kode isi (publik)
//   fill_token_sha256      SHA-256(fill token hex); fill token = hex(PBKDF2(kode isi))
//   read_token_salt        salt PBKDF2 kode baca untuk read token (publik)
//   read_token_sha256      SHA-256(read token hex); read token = hex(PBKDF2(kode baca))
//   encrypted_private_key  private key PKCS#8 di-encrypt AES-256-GCM dengan
//                          key = PBKDF2(kode baca, salt sendiri)
//
// Semua PBKDF2 = PBKDF2-SHA256, 600.000 iterasi, 256 bit.

import { PBKDF2_ITERATIONS, deriveToken } from "./decrypt.js";

export const MIN_FILL_CODE_LENGTH = 12;
export const MIN_READ_CODE_LENGTH = 16;

export async function createSetupPayload(fillCode, readCode) {
  if (typeof fillCode !== "string" || [...fillCode].length < MIN_FILL_CODE_LENGTH) {
    throw new Error("kode isi minimal " + MIN_FILL_CODE_LENGTH + " karakter");
  }
  if (typeof readCode !== "string" || [...readCode].length < MIN_READ_CODE_LENGTH) {
    throw new Error("kode baca minimal " + MIN_READ_CODE_LENGTH + " karakter");
  }
  if (fillCode === readCode) {
    throw new Error("kode baca wajib berbeda dari kode isi");
  }
  if (fillCode.length > 500 || readCode.length > 500) {
    throw new Error("kode maksimal 500 karakter");
  }

  const keyPair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const publicRaw = new Uint8Array(await crypto.subtle.exportKey("raw", keyPair.publicKey));
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", keyPair.privateKey));

  const wrapSalt = crypto.getRandomValues(new Uint8Array(16));
  const wrapIv = crypto.getRandomValues(new Uint8Array(12));
  const fillTokenSalt = crypto.getRandomValues(new Uint8Array(16));
  const readTokenSalt = crypto.getRandomValues(new Uint8Array(16));

  const material = await crypto.subtle.importKey("raw", new TextEncoder().encode(readCode), "PBKDF2", false, ["deriveKey"]);
  const wrapKey = await crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt: wrapSalt, iterations: PBKDF2_ITERATIONS },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"],
  );
  const wrapped = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: wrapIv }, wrapKey, pkcs8));
  pkcs8.fill(0);

  const fillTokenSaltBase64 = btoa(String.fromCharCode(...fillTokenSalt));
  const readTokenSaltBase64 = btoa(String.fromCharCode(...readTokenSalt));
  const fillToken = await deriveToken(fillCode, fillTokenSaltBase64);
  const readToken = await deriveToken(readCode, readTokenSaltBase64);
  const fillHash = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(fillToken)));
  const readHash = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(readToken)));

  return {
    publicKey: btoa(String.fromCharCode(...publicRaw)),
    fillTokenSalt: fillTokenSaltBase64,
    fillTokenSha256: Array.from(fillHash, (b) => b.toString(16).padStart(2, "0")).join(""),
    readTokenSalt: readTokenSaltBase64,
    readTokenSha256: Array.from(readHash, (b) => b.toString(16).padStart(2, "0")).join(""),
    encryptedPrivateKey: JSON.stringify({
      v: 2,
      kdf: "pbkdf2-sha256",
      iterations: PBKDF2_ITERATIONS,
      salt: btoa(String.fromCharCode(...wrapSalt)),
      iv: btoa(String.fromCharCode(...wrapIv)),
      ct: btoa(Array.from(wrapped, (b) => String.fromCharCode(b)).join("")),
    }),
  };
}
