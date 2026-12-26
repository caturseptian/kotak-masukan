import { ASPECTS, deriveToken, openSubmissions } from "./decrypt.js";

// Label = teks pertanyaan di public/index.html.
const ASPECT_LABELS = {
  communication: "Komunikasi",
  direction: "Cara membagi tugas dan memberi arahan",
  incident_response: "Respons saat ada masalah atau error",
  openness: "Terbuka terhadap masukan dan pendapat berbeda",
  technical: "Kemampuan teknis",
  leadership: "Kepemimpinan dan keputusan",
  attitude: "Sikap dan cara memperlakukan rekan kerja",
};

const form = document.getElementById("read-form");
const openButton = document.getElementById("open");
const result = document.getElementById("result");
const report = document.getElementById("report");

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const codeInput = document.getElementById("read-code");
  const readCode = codeInput.value;
  if (readCode.length === 0) {
    result.textContent = "Isi kode baca dulu.";
    return;
  }

  openButton.disabled = true;
  report.hidden = true;
  result.textContent = "Memeriksa kode baca...";

  try {
    const configResponse = await fetch("/api/config", { cache: "no-store", credentials: "omit" });
    if (configResponse.status !== 200) {
      result.textContent = "Gagal memuat konfigurasi.";
      return;
    }
    const config = await configResponse.json();
    if (!config.configured) {
      result.textContent = "Kotak masukan belum di-setup.";
      return;
    }
    // Kode baca tidak dikirim; yang dikirim hanya read token hasil PBKDF2.
    const token = await deriveToken(readCode, config.readTokenSalt);
    const response = await fetch("/api/read", {
      method: "POST",
      cache: "no-store",
      credentials: "omit",
      headers: { "X-Read-Token": token },
    });
    if (response.status !== 200) {
      result.textContent = await response.text();
      return;
    }
    const data = await response.json();
    if (data === null || typeof data.encryptedKey !== "string" || !Array.isArray(data.payloads)) {
      result.textContent = "Jawaban server tidak dikenal.";
      return;
    }

    result.textContent = "Membuka isian...";
    const opened = await openSubmissions(readCode, data.encryptedKey, data.payloads, config.publicKey);
    codeInput.value = "";

    // Rata-rata per aspect.
    document.getElementById("count").textContent =
      "Jumlah isian: " + opened.submissions.length + (opened.failed > 0 ? " (gagal dibuka: " + opened.failed + ")" : "");
    const averages = document.getElementById("averages");
    averages.replaceChildren();
    for (const aspect of ASPECTS) {
      const values = opened.submissions.map((s) => s.ratings[aspect]).filter((v) => v !== null);
      const dt = document.createElement("dt");
      dt.textContent = ASPECT_LABELS[aspect];
      const dd = document.createElement("dd");
      dd.textContent =
        values.length === 0
          ? "- (0 nilai)"
          : (values.reduce((a, b) => a + b, 0) / values.length).toFixed(2) + " (" + values.length + " nilai)";
      averages.append(dt, dd);
    }

    // Setiap isian; teks selalu lewat textContent, bukan innerHTML.
    const list = document.getElementById("submissions");
    list.replaceChildren();
    opened.submissions.forEach((submission, index) => {
      const article = document.createElement("article");
      article.className = "submission";
      const title = document.createElement("h3");
      title.textContent = "Isian " + (index + 1);
      const details = document.createElement("dl");
      for (const [label, text] of [
        ["Yang perlu dipertahankan", submission.keep],
        ["Yang perlu diubah", submission.change],
        ["Kritik, saran, apa saja", submission.other],
      ]) {
        if (text !== "") {
          const dt = document.createElement("dt");
          dt.textContent = label;
          const dd = document.createElement("dd");
          dd.textContent = text;
          details.append(dt, dd);
        }
      }
      for (const aspect of ASPECTS) {
        if (submission.ratings[aspect] !== null) {
          const dt = document.createElement("dt");
          dt.textContent = ASPECT_LABELS[aspect];
          const dd = document.createElement("dd");
          dd.textContent = String(submission.ratings[aspect]);
          details.append(dt, dd);
        }
      }
      article.append(title, details);
      list.append(article);
    });

    report.hidden = false;
    result.textContent = "";
  } catch (error) {
    result.textContent = error instanceof Error && error.message === "kode baca salah" ? "Kode baca salah." : "Gagal membuka isian.";
  } finally {
    openButton.disabled = false;
  }
});
