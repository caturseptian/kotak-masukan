// Command kotak-masukan: keygen dan decrypt isian, dijalankan di laptop Tian.
//
//	kotak-masukan keygen
//	    Membuat key pair P-256 dan meminta passphrase dua kali. Private key
//	    di-encrypt dengan passphrase (PBKDF2-SHA256 600.000 iterasi + AES-256-GCM)
//	    lalu ditulis ke ~/.local/share/kotak-masukan/private-key.json
//	    (mode 0600, tidak menimpa). Public key ditulis ke public/public-key.js.
//
//	kotak-masukan open --export export.json
//	    Meminta passphrase, lalu decrypt semua isian dari hasil
//	    `wrangler d1 execute DB --remote --json --command "SELECT payload FROM submissions"`.
//	    Menolak berjalan sebelum CLOSES_AT di wrangler.toml. Urutan isian diacak.
//
// Passphrase dibaca dari terminal tanpa echo. Bila stdin bukan terminal (uji
// otomatis), passphrase dibaca per baris dari stdin.
//
// Dependency di luar standard library: golang.org/x/term (baca passphrase tanpa echo).
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"bufio"
	"crypto/hkdf"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/term"
)

// Jumlah iterasi PBKDF2-SHA256 untuk passphrase private key (rekomendasi OWASP 2023+).
const pbkdf2Iterations = 600000

// Panjang minimal passphrase private key.
const minPassphraseLength = 12

// Urutan dan label aspect = urutan di public/index.html.
var aspects = []string{"communication", "direction", "incident_response", "openness", "technical", "leadership", "attitude"}

var aspectLabels = map[string]string{
	"communication":     "Komunikasi",
	"direction":         "Cara membagi tugas dan memberi arahan",
	"incident_response": "Respons saat ada masalah atau error",
	"openness":          "Terbuka terhadap masukan",
	"technical":         "Kemampuan teknis",
	"leadership":        "Kepemimpinan dan keputusan",
	"attitude":          "Sikap terhadap rekan kerja",
}

type payload struct {
	V   int    `json:"v"`
	EPK string `json:"epk"`
	IV  string `json:"iv"`
	CT  string `json:"ct"`
}

// Format berkas private key terenkripsi.
type keyFile struct {
	V          int    `json:"v"`
	KDF        string `json:"kdf"`
	Iterations int    `json:"iterations"`
	Salt       string `json:"salt"`
	IV         string `json:"iv"`
	CT         string `json:"ct"`
}

type submission struct {
	Ratings map[string]*int `json:"ratings"`
	Keep    string          `json:"keep"`
	Change  string          `json:"change"`
	Other   string          `json:"other"`
}

type d1Result struct {
	Results []struct {
		Payload string `json:"payload"`
	} `json:"results"`
	Success bool `json:"success"`
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "pakai: kotak-masukan keygen | kotak-masukan open --export export.json")
		os.Exit(2)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, "galat: home dir:", err)
		os.Exit(1)
	}
	defaultPrivateKey := filepath.Join(home, ".local", "share", "kotak-masukan", "private-key.json")

	switch os.Args[1] {
	case "keygen":
		flags := flag.NewFlagSet("keygen", flag.ExitOnError)
		privateKeyPath := flags.String("private-key", defaultPrivateKey, "path private key (tidak boleh sudah ada)")
		publicKeyJS := flags.String("public-key-js", filepath.Join("public", "public-key.js"), "path public key JS")
		flags.Parse(os.Args[2:])

		if _, err := os.Stat(*privateKeyPath); err == nil {
			fmt.Fprintln(os.Stderr, "galat: private key sudah ada, tidak ditimpa:", *privateKeyPath)
			os.Exit(1)
		} else if !errors.Is(err, fs.ErrNotExist) {
			fmt.Fprintln(os.Stderr, "galat:", err)
			os.Exit(1)
		}

		// Passphrase diminta dua kali dan wajib sama.
		stdinReader := bufio.NewReader(os.Stdin)
		passphrases := make([]string, 0, 2)
		for _, prompt := range []string{"Passphrase baru (min. 12 karakter): ", "Ulangi passphrase: "} {
			if term.IsTerminal(int(os.Stdin.Fd())) {
				fmt.Fprint(os.Stderr, prompt)
				typed, err := term.ReadPassword(int(os.Stdin.Fd()))
				fmt.Fprintln(os.Stderr)
				if err != nil {
					fmt.Fprintln(os.Stderr, "galat: baca passphrase:", err)
					os.Exit(1)
				}
				passphrases = append(passphrases, string(typed))
			} else {
				line, err := stdinReader.ReadString('\n')
				if err != nil {
					fmt.Fprintln(os.Stderr, "galat: baca passphrase dari stdin:", err)
					os.Exit(1)
				}
				passphrases = append(passphrases, strings.TrimRight(line, "\r\n"))
			}
		}
		if passphrases[0] != passphrases[1] {
			fmt.Fprintln(os.Stderr, "galat: passphrase tidak sama")
			os.Exit(1)
		}
		if len([]rune(passphrases[0])) < minPassphraseLength {
			fmt.Fprintln(os.Stderr, "galat: passphrase minimal", minPassphraseLength, "karakter")
			os.Exit(1)
		}

		privateKey, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			fmt.Fprintln(os.Stderr, "galat: generate key:", err)
			os.Exit(1)
		}

		salt := make([]byte, 16)
		if _, err := rand.Read(salt); err != nil {
			fmt.Fprintln(os.Stderr, "galat: crypto/rand:", err)
			os.Exit(1)
		}
		wrapKey, err := pbkdf2.Key(sha256.New, passphrases[0], salt, pbkdf2Iterations, 32)
		if err != nil {
			fmt.Fprintln(os.Stderr, "galat: pbkdf2:", err)
			os.Exit(1)
		}
		wrapBlock, err := aes.NewCipher(wrapKey)
		if err != nil {
			fmt.Fprintln(os.Stderr, "galat:", err)
			os.Exit(1)
		}
		wrapGCM, err := cipher.NewGCM(wrapBlock)
		if err != nil {
			fmt.Fprintln(os.Stderr, "galat:", err)
			os.Exit(1)
		}
		wrapIV := make([]byte, 12)
		if _, err := rand.Read(wrapIV); err != nil {
			fmt.Fprintln(os.Stderr, "galat: crypto/rand:", err)
			os.Exit(1)
		}
		keyFileJSON, err := json.Marshal(keyFile{
			V:          1,
			KDF:        "pbkdf2-sha256",
			Iterations: pbkdf2Iterations,
			Salt:       base64.StdEncoding.EncodeToString(salt),
			IV:         base64.StdEncoding.EncodeToString(wrapIV),
			CT:         base64.StdEncoding.EncodeToString(wrapGCM.Seal(nil, wrapIV, privateKey.Bytes(), nil)),
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "galat:", err)
			os.Exit(1)
		}

		if err := os.MkdirAll(filepath.Dir(*privateKeyPath), 0o700); err != nil {
			fmt.Fprintln(os.Stderr, "galat:", err)
			os.Exit(1)
		}
		// O_EXCL: gagal bila berkas muncul di antara Stat dan sini.
		file, err := os.OpenFile(*privateKeyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			fmt.Fprintln(os.Stderr, "galat:", err)
			os.Exit(1)
		}
		if _, err := file.Write(append(keyFileJSON, '\n')); err != nil {
			file.Close()
			fmt.Fprintln(os.Stderr, "galat:", err)
			os.Exit(1)
		}
		if err := file.Close(); err != nil {
			fmt.Fprintln(os.Stderr, "galat:", err)
			os.Exit(1)
		}

		publicKey := base64.StdEncoding.EncodeToString(privateKey.PublicKey().Bytes())
		js := "// Public key Tian (P-256, uncompressed, base64). Dibuat oleh `kotak-masukan keygen`.\n" +
			"// Private key pasangannya hanya ada di laptop Tian.\n" +
			"export const PUBLIC_KEY = \"" + publicKey + "\";\n"
		if err := os.WriteFile(*publicKeyJS, []byte(js), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "galat:", err)
			os.Exit(1)
		}
		fmt.Println("private key:", *privateKeyPath)
		fmt.Println("public key :", publicKey)
		fmt.Println("ditulis ke :", *publicKeyJS)
		fmt.Println("Backup berkas private key ini dan ingat passphrase-nya. Tanpa keduanya, isian tidak bisa dibuka.")

	case "open":
		flags := flag.NewFlagSet("open", flag.ExitOnError)
		privateKeyPath := flags.String("private-key", defaultPrivateKey, "path private key")
		exportPath := flags.String("export", "", "hasil wrangler d1 execute --json (wajib)")
		wranglerToml := flags.String("wrangler-toml", "wrangler.toml", "path wrangler.toml (untuk CLOSES_AT)")
		flags.Parse(os.Args[2:])
		if *exportPath == "" {
			fmt.Fprintln(os.Stderr, "galat: --export wajib diisi")
			os.Exit(2)
		}

		// Isian hanya dibuka sesudah pengisian ditutup, sesuai janji di halaman.
		toml, err := os.ReadFile(*wranglerToml)
		if err != nil {
			fmt.Fprintln(os.Stderr, "galat:", err)
			os.Exit(1)
		}
		match := regexp.MustCompile(`(?m)^CLOSES_AT = "([^"]+)"$`).FindSubmatch(toml)
		if match == nil {
			fmt.Fprintln(os.Stderr, "galat: CLOSES_AT tidak ada di", *wranglerToml)
			os.Exit(1)
		}
		closesAt, err := time.Parse(time.RFC3339, string(match[1]))
		if err != nil {
			fmt.Fprintln(os.Stderr, "galat: CLOSES_AT bukan RFC 3339:", err)
			os.Exit(1)
		}
		if time.Now().Before(closesAt) {
			fmt.Fprintln(os.Stderr, "ditolak: pengisian belum ditutup, buka sesudah", closesAt.Format(time.RFC3339))
			os.Exit(1)
		}

		keyFileBytes, err := os.ReadFile(*privateKeyPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "galat:", err)
			os.Exit(1)
		}
		var stored keyFile
		keyDecoder := json.NewDecoder(strings.NewReader(string(keyFileBytes)))
		keyDecoder.DisallowUnknownFields()
		if err := keyDecoder.Decode(&stored); err != nil {
			fmt.Fprintln(os.Stderr, "galat: berkas private key rusak:", err)
			os.Exit(1)
		}
		if stored.V != 1 || stored.KDF != "pbkdf2-sha256" || stored.Iterations != pbkdf2Iterations {
			fmt.Fprintln(os.Stderr, "galat: format berkas private key tidak dikenal")
			os.Exit(1)
		}
		storedSalt, err1 := base64.StdEncoding.DecodeString(stored.Salt)
		storedIV, err2 := base64.StdEncoding.DecodeString(stored.IV)
		storedCT, err3 := base64.StdEncoding.DecodeString(stored.CT)
		if err1 != nil || err2 != nil || err3 != nil || len(storedSalt) != 16 || len(storedIV) != 12 {
			fmt.Fprintln(os.Stderr, "galat: berkas private key rusak")
			os.Exit(1)
		}

		var passphrase string
		if term.IsTerminal(int(os.Stdin.Fd())) {
			fmt.Fprint(os.Stderr, "Passphrase private key: ")
			typed, err := term.ReadPassword(int(os.Stdin.Fd()))
			fmt.Fprintln(os.Stderr)
			if err != nil {
				fmt.Fprintln(os.Stderr, "galat: baca passphrase:", err)
				os.Exit(1)
			}
			passphrase = string(typed)
		} else {
			line, err := bufio.NewReader(os.Stdin).ReadString('\n')
			if err != nil {
				fmt.Fprintln(os.Stderr, "galat: baca passphrase dari stdin:", err)
				os.Exit(1)
			}
			passphrase = strings.TrimRight(line, "\r\n")
		}

		unwrapKey, err := pbkdf2.Key(sha256.New, passphrase, storedSalt, stored.Iterations, 32)
		if err != nil {
			fmt.Fprintln(os.Stderr, "galat: pbkdf2:", err)
			os.Exit(1)
		}
		unwrapBlock, err := aes.NewCipher(unwrapKey)
		if err != nil {
			fmt.Fprintln(os.Stderr, "galat:", err)
			os.Exit(1)
		}
		unwrapGCM, err := cipher.NewGCM(unwrapBlock)
		if err != nil {
			fmt.Fprintln(os.Stderr, "galat:", err)
			os.Exit(1)
		}
		keyBytes, err := unwrapGCM.Open(nil, storedIV, storedCT, nil)
		if err != nil {
			fmt.Fprintln(os.Stderr, "ditolak: passphrase salah")
			os.Exit(1)
		}
		privateKey, err := ecdh.P256().NewPrivateKey(keyBytes)
		if err != nil {
			fmt.Fprintln(os.Stderr, "galat: private key tidak valid:", err)
			os.Exit(1)
		}
		recipientRaw := privateKey.PublicKey().Bytes()

		exportBytes, err := os.ReadFile(*exportPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "galat:", err)
			os.Exit(1)
		}
		var results []d1Result
		if err := json.Unmarshal(exportBytes, &results); err != nil {
			fmt.Fprintln(os.Stderr, "galat: export bukan JSON wrangler d1 execute --json:", err)
			os.Exit(1)
		}
		if len(results) != 1 || !results[0].Success {
			fmt.Fprintln(os.Stderr, "galat: export wajib berisi tepat 1 hasil query yang sukses")
			os.Exit(1)
		}

		submissions := make([]submission, 0, len(results[0].Results))
		failed := 0
		for _, row := range results[0].Results {
			var p payload
			if err := json.Unmarshal([]byte(row.Payload), &p); err != nil || p.V != 1 {
				failed++
				continue
			}
			epk, err1 := base64.StdEncoding.DecodeString(p.EPK)
			iv, err2 := base64.StdEncoding.DecodeString(p.IV)
			ct, err3 := base64.StdEncoding.DecodeString(p.CT)
			if err1 != nil || err2 != nil || err3 != nil || len(epk) != 65 || len(iv) != 12 {
				failed++
				continue
			}
			ephemeral, err := ecdh.P256().NewPublicKey(epk)
			if err != nil {
				failed++
				continue
			}
			shared, err := privateKey.ECDH(ephemeral)
			if err != nil {
				failed++
				continue
			}
			salt := make([]byte, 0, 130)
			salt = append(salt, epk...)
			salt = append(salt, recipientRaw...)
			aesKey, err := hkdf.Key(sha256.New, shared, salt, "kotak-masukan v1", 32)
			if err != nil {
				failed++
				continue
			}
			block, err := aes.NewCipher(aesKey)
			if err != nil {
				failed++
				continue
			}
			gcm, err := cipher.NewGCM(block)
			if err != nil {
				failed++
				continue
			}
			plaintext, err := gcm.Open(nil, iv, ct, nil)
			if err != nil {
				failed++
				continue
			}
			var s submission
			decoder := json.NewDecoder(strings.NewReader(string(plaintext)))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&s); err != nil {
				failed++
				continue
			}
			submissions = append(submissions, s)
		}

		// Fisher-Yates dengan crypto/rand: urutan tampil tidak mengikuti urutan database.
		for i := len(submissions) - 1; i > 0; i-- {
			n, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
			if err != nil {
				fmt.Fprintln(os.Stderr, "galat: crypto/rand:", err)
				os.Exit(1)
			}
			j := int(n.Int64())
			submissions[i], submissions[j] = submissions[j], submissions[i]
		}

		fmt.Printf("# Kotak Masukan\n\nJumlah isian: %d (gagal decrypt/validasi: %d)\n\n## Rata-rata nilai\n\n", len(submissions), failed)
		for _, aspect := range aspects {
			total, count := 0, 0
			for _, s := range submissions {
				value, ok := s.Ratings[aspect]
				if ok && value != nil && *value >= 1 && *value <= 5 {
					total += *value
					count++
				}
			}
			if count == 0 {
				fmt.Printf("- %s: - (0 nilai)\n", aspectLabels[aspect])
			} else {
				fmt.Printf("- %s: %.2f (%d nilai)\n", aspectLabels[aspect], float64(total)/float64(count), count)
			}
		}
		for i, s := range submissions {
			fmt.Printf("\n## Isian %d\n\n", i+1)
			for _, aspect := range aspects {
				value, ok := s.Ratings[aspect]
				if ok && value != nil {
					fmt.Printf("- %s: %d\n", aspectLabels[aspect], *value)
				}
			}
			if s.Keep != "" {
				fmt.Printf("\n**Dipertahankan:**\n\n%s\n", s.Keep)
			}
			if s.Change != "" {
				fmt.Printf("\n**Diubah:**\n\n%s\n", s.Change)
			}
			if s.Other != "" {
				fmt.Printf("\n**Lainnya:**\n\n%s\n", s.Other)
			}
		}
		if failed > 0 {
			os.Exit(1)
		}

	default:
		fmt.Fprintln(os.Stderr, "perintah tidak dikenal:", os.Args[1])
		os.Exit(2)
	}
}
