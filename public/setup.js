import { createSetupPayload, MIN_FILL_CODE_LENGTH, MIN_READ_CODE_LENGTH } from "./keygen.js";

const form = document.getElementById("setup-form");
const saveButton = document.getElementById("save");
const result = document.getElementById("result");
const status = document.getElementById("status");

fetch("/api/config", { cache: "no-store", credentials: "omit" })
  .then((r) => (r.ok ? r.json() : Promise.reject(new Error("config " + r.status))))
  .then((data) => {
    if (data.configured) {
      status.textContent = "Setup sudah selesai. Halaman ini tidak bisa dipakai lagi.";
      saveButton.disabled = true;
      for (const fieldset of form.querySelectorAll("fieldset")) {
        fieldset.disabled = true;
      }
    } else {
      status.textContent = "Belum di-setup.";
    }
  })
  .catch(() => {
    status.textContent = "Gagal memuat status. Muat ulang.";
  });

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  result.textContent = "";

  const setupToken = document.getElementById("setup-token").value;
  const fillCode = document.getElementById("fill-code").value;
  const fillCodeAgain = document.getElementById("fill-code-again").value;
  const readCode = document.getElementById("read-code").value;
  const readCodeAgain = document.getElementById("read-code-again").value;

  if (setupToken.length === 0) {
    result.textContent = "Isi setup token.";
    return;
  }
  if (fillCode !== fillCodeAgain) {
    result.textContent = "Kode isi dan ulangannya tidak sama.";
    return;
  }
  if (readCode !== readCodeAgain) {
    result.textContent = "Kode baca dan ulangannya tidak sama.";
    return;
  }
  if ([...fillCode].length < MIN_FILL_CODE_LENGTH) {
    result.textContent = "Kode isi minimal " + MIN_FILL_CODE_LENGTH + " karakter.";
    return;
  }
  if ([...readCode].length < MIN_READ_CODE_LENGTH) {
    result.textContent = "Kode baca minimal " + MIN_READ_CODE_LENGTH + " karakter.";
    return;
  }
  if (fillCode === readCode) {
    result.textContent = "Kode baca wajib berbeda dari kode isi.";
    return;
  }

  saveButton.disabled = true;
  result.textContent = "Membuat key (beberapa detik)...";
  try {
    const payload = await createSetupPayload(fillCode, readCode);
    const response = await fetch("/api/setup", {
      method: "POST",
      cache: "no-store",
      credentials: "omit",
      headers: { "Content-Type": "application/json", "X-Setup-Token": setupToken },
      body: JSON.stringify(payload),
    });
    if (response.status === 204) {
      form.reset();
      for (const fieldset of form.querySelectorAll("fieldset")) {
        fieldset.disabled = true;
      }
      status.textContent = "Setup sudah selesai. Halaman ini tidak bisa dipakai lagi.";
      result.textContent = "Setup selesai. Bagikan link halaman utama dan kode isi ke teman-teman. Simpan kode baca baik-baik.";
      return;
    }
    result.textContent = "Gagal: " + (await response.text());
    saveButton.disabled = false;
  } catch (error) {
    result.textContent = "Gagal: " + (error instanceof Error ? error.message : "galat tidak dikenal");
    saveButton.disabled = false;
  }
});
