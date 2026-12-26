// Command kotak-masukan: keygen dan decrypt isian, dijalankan di laptop Tian.
//
//	kotak-masukan keygen
//	    Membuat key pair P-256. Private key ditulis ke
//	    ~/.local/share/kotak-masukan/private-key.txt (mode 0600, tidak menimpa),
//	    public key ditulis ke public/public-key.js.
//
//	kotak-masukan open --export export.json
//	    Decrypt semua isian dari hasil
//	    `wrangler d1 execute DB --remote --json --command "SELECT payload FROM submissions"`.
//	    Menolak berjalan sebelum CLOSES_AT di wrangler.toml. Urutan isian diacak.
//
// Hanya standard library Go.
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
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
)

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
	defaultPrivateKey := filepath.Join(home, ".local", "share", "kotak-masukan", "private-key.txt")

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

		privateKey, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			fmt.Fprintln(os.Stderr, "galat: generate key:", err)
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
		if _, err := file.WriteString(base64.StdEncoding.EncodeToString(privateKey.Bytes()) + "\n"); err != nil {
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
		fmt.Println("Backup private key ini di tempat aman. Tanpa private key, isian tidak bisa dibuka.")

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

		keyText, err := os.ReadFile(*privateKeyPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "galat:", err)
			os.Exit(1)
		}
		keyBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(keyText)))
		if err != nil {
			fmt.Fprintln(os.Stderr, "galat: private key bukan base64:", err)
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
