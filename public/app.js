import { encrypt } from "./encrypt.js";
import { deriveToken } from "./decrypt.js";

// Diisi dari GET /api/config (hasil setup di /setup.html).
let config = null;

const ASPECTS = ["communication", "direction", "incident_response", "openness", "technical", "leadership", "attitude"];

// Tombol 1-5 + "Lewati" untuk setiap aspect.
for (const box of document.querySelectorAll(".rating")) {
  const aspect = box.dataset.aspect;
  if (!ASPECTS.includes(aspect)) {
    throw new Error("aspect tidak dikenal: " + aspect);
  }
  const group = document.createElement("div");
  group.className = "choices";
  group.setAttribute("role", "radiogroup");
  group.setAttribute("aria-label", box.querySelector("p").textContent);
  for (const value of ["1", "2", "3", "4", "5", ""]) {
    const label = document.createElement("label");
    const input = document.createElement("input");
    input.type = "radio";
    input.name = aspect;
    input.value = value;
    if (value === "") {
      input.checked = true;
    }
    label.append(input, document.createTextNode(value === "" ? "Lewati" : value));
    group.append(label);
  }
  box.append(group);
}

const form = document.getElementById("form");
const submitButton = document.getElementById("submit");
const result = document.getElementById("result");
const status = document.getElementById("status");

fetch("/api/config", { cache: "no-store", credentials: "omit" })
  .then((r) => (r.ok ? r.json() : Promise.reject(new Error("config " + r.status))))
  .then((data) => {
    const closesAt = new Date(data.closesAt).toLocaleString("id-ID", {
      timeZone: "Asia/Jakarta",
      dateStyle: "full",
      timeStyle: "short",
    });
    if (!data.configured) {
      status.textContent = "Kotak masukan belum siap. Tunggu kabar dari Tian.";
      submitButton.disabled = true;
    } else if (data.closed) {
      status.textContent = "Pengisian sudah ditutup pada " + closesAt + " WIB.";
      submitButton.disabled = true;
    } else {
      config = data;
      status.textContent = "Pengisian dibuka sampai " + closesAt + " WIB.";
    }
  })
  .catch(() => {
    status.textContent = "Gagal memuat halaman. Muat ulang.";
    submitButton.disabled = true;
  });

const confirmSection = document.getElementById("confirm");
const confirmSummary = document.getElementById("confirm-summary");
const confirmYes = document.getElementById("confirm-yes");
const confirmBack = document.getElementById("confirm-back");

// Isian yang menunggu konfirmasi. Form dikunci selama konfirmasi, jadi isi ini
// sama persis dengan yang dilihat pengisi di ringkasan.
let pending = null;

// Langkah 1: tombol Kirim hanya menampilkan ringkasan untuk dikonfirmasi.
form.addEventListener("submit", (event) => {
  event.preventDefault();
  result.textContent = "";

  const password = document.getElementById("password").value;
  if (password.length === 0) {
    result.textContent = "Isi kode isi dari grup dulu.";
    return;
  }

  const ratings = {};
  for (const aspect of ASPECTS) {
    const checked = form.querySelector('input[name="' + aspect + '"]:checked');
    ratings[aspect] = checked === null || checked.value === "" ? null : Number(checked.value);
  }
  const submission = {
    ratings: ratings,
    keep: document.getElementById("keep").value.trim(),
    change: document.getElementById("change").value.trim(),
    other: document.getElementById("other").value.trim(),
  };

  const allEmpty =
    ASPECTS.every((a) => ratings[a] === null) && submission.keep === "" && submission.change === "" && submission.other === "";
  if (allEmpty) {
    result.textContent = "Isiannya masih kosong.";
    return;
  }

  // Ringkasan disusun dengan textContent, bukan innerHTML.
  confirmSummary.replaceChildren();
  for (const [label, text] of [
    ["Yang perlu dipertahankan", submission.keep],
    ["Yang perlu diubah", submission.change],
    ["Kritik, saran, apa saja", submission.other],
  ]) {
    const dt = document.createElement("dt");
    dt.textContent = label;
    const dd = document.createElement("dd");
    dd.textContent = text === "" ? "(kosong)" : text;
    confirmSummary.append(dt, dd);
  }
  for (const box of document.querySelectorAll(".rating")) {
    const aspect = box.dataset.aspect;
    const dt = document.createElement("dt");
    dt.textContent = box.querySelector("p").textContent;
    const dd = document.createElement("dd");
    dd.textContent = ratings[aspect] === null ? "dilewati" : String(ratings[aspect]);
    confirmSummary.append(dt, dd);
  }

  pending = { submission: submission, password: password };
  for (const fieldset of form.querySelectorAll("fieldset")) {
    fieldset.disabled = true;
  }
  submitButton.disabled = true;
  confirmSection.hidden = false;
  confirmSection.scrollIntoView({ block: "start" });
  confirmYes.focus();
});

confirmBack.addEventListener("click", () => {
  pending = null;
  confirmSection.hidden = true;
  for (const fieldset of form.querySelectorAll("fieldset")) {
    fieldset.disabled = false;
  }
  submitButton.disabled = false;
  submitButton.scrollIntoView({ block: "center" });
});

// Langkah 2: baru di sini isian di-encrypt lalu dikirim.
confirmYes.addEventListener("click", async () => {
  if (pending === null || config === null) {
    return;
  }
  const password = pending.password;
  confirmYes.disabled = true;
  confirmBack.disabled = true;
  result.textContent = "Memeriksa kode isi, encrypt, lalu mengirim...";

  let sent = false;
  try {
    // Kode isi tidak dikirim; yang dikirim hanya fill token hasil PBKDF2.
    const fillToken = await deriveToken(password, config.fillTokenSalt);
    const encrypted = await encrypt(JSON.stringify(pending.submission), config.publicKey);
    const response = await fetch("/api/submit", {
      method: "POST",
      cache: "no-store",
      credentials: "omit",
      headers: { "Content-Type": "application/json", "X-Fill-Token": fillToken },
      body: JSON.stringify(encrypted),
    });
    if (response.status === 204) {
      sent = true;
      result.textContent = "Terkirim. Terima kasih! Mau menambah lagi? Silakan isi ulang, termasuk kode isi.";
    } else {
      result.textContent = "Gagal: " + (await response.text()) + " Isianmu belum terkirim dan masih ada di form.";
    }
  } catch (error) {
    result.textContent = "Gagal mengirim. Cek koneksi lalu coba lagi. Isianmu masih ada di form.";
  } finally {
    pending = null;
    confirmSection.hidden = true;
    confirmYes.disabled = false;
    confirmBack.disabled = false;
    for (const fieldset of form.querySelectorAll("fieldset")) {
      fieldset.disabled = false;
    }
    submitButton.disabled = false;
    if (sent) {
      // Form dikosongkan termasuk kode isi: setiap isian baru wajib memasukkan kode isi lagi.
      form.reset();
    }
    result.scrollIntoView({ block: "center" });
  }
});
