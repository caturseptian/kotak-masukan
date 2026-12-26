import { encrypt } from "./encrypt.js";
import { PUBLIC_KEY } from "./public-key.js";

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

fetch("/api/status", { cache: "no-store", credentials: "omit" })
  .then((r) => (r.ok ? r.json() : Promise.reject(new Error("status " + r.status))))
  .then((data) => {
    const closesAt = new Date(data.closesAt).toLocaleString("id-ID", {
      timeZone: "Asia/Jakarta",
      dateStyle: "full",
      timeStyle: "short",
    });
    if (data.closed) {
      status.textContent = "Pengisian sudah ditutup pada " + closesAt + " WIB.";
      submitButton.disabled = true;
    } else {
      status.textContent = "Pengisian dibuka sampai " + closesAt + " WIB.";
    }
  })
  .catch(() => {
    status.textContent = "";
  });

form.addEventListener("submit", async (event) => {
  event.preventDefault();

  const password = document.getElementById("password").value;
  if (password.length === 0) {
    result.textContent = "Isi sandi dari grup dulu.";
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

  submitButton.disabled = true;
  result.textContent = "Encrypt lalu mengirim...";

  try {
    const encrypted = await encrypt(JSON.stringify(submission), PUBLIC_KEY);
    const response = await fetch("/api/submit", {
      method: "POST",
      cache: "no-store",
      credentials: "omit",
      headers: { "Content-Type": "application/json", "X-Password": password },
      body: JSON.stringify(encrypted),
    });
    if (response.status === 204) {
      // Sandi dipertahankan supaya pengisi bisa langsung mengirim isian berikutnya.
      form.reset();
      document.getElementById("password").value = password;
      result.textContent = "Terkirim. Terima kasih! Mau menambah lagi? Silakan isi ulang.";
    } else {
      result.textContent = "Gagal: " + (await response.text());
    }
  } catch (error) {
    result.textContent = "Gagal mengirim. Cek koneksi lalu coba lagi.";
  } finally {
    submitButton.disabled = false;
  }
});
