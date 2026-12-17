# Cryptography 3: TLS, Key Exchange, dan Certificate

Artikel pertama membahas alat-alatnya satu per satu: hashing, MAC, signature, key exchange, dan encryption. Artikel kedua membahas certificate: sebuah record yang di-sign CA untuk mengikat public key ke identitas.

Artikel ini membahas bagaimana **TLS 1.3** merangkai semuanya dalam satu koneksi. Pembagian tugasnya:

| Bagian | Menjawab | Contoh |
|---|---|---|
| **Key exchange** | bagaimana kita punya secret bersama lewat jalur terbuka | X25519, `X25519MLKEM768` |
| **Certificate** | public key server ini milik siapa | X.509, di-sign CA |
| **`CertificateVerify`** | apakah server benar-benar memegang private key certificate | signature ECDSA P-256 / RSA-PSS |
| **AEAD** | bagaimana data dilindungi setelahnya | AES-GCM, ChaCha20-Poly1305 |
| **HKDF** | bagaimana shared secret diubah menjadi key enkripsi | HKDF-SHA256 / SHA384 |

## Pengertian SSL/TLS

**TLS (Transport Layer Security)** adalah protokol yang mengamankan komunikasi dua pihak lewat jaringan yang tidak dipercaya, seperti internet. **SSL (Secure Sockets Layer)** adalah pendahulunya, buatan Netscape. Ketika standarnya diambil alih IETF pada 1999, namanya diganti menjadi TLS.

Semua versi SSL sudah usang dan tidak aman. Istilah "SSL" masih bertahan karena kebiasaan: "sertifikat SSL", "SSL/TLS", dan nama library OpenSSL hampir selalu merujuk ke TLS. Certificate-nya sendiri berformat X.509 dan tidak terikat ke versi SSL atau TLS tertentu.

### Apa yang dijamin TLS

| Jaminan | Artinya | Tanpa jaminan ini |
|---|---|---|
| **Confidentiality** | isi data hanya bisa dibaca kedua pihak | penyadap di Wi-Fi atau ISP bisa membaca password dan cookie |
| **Integrity** | perubahan data di perjalanan pasti terdeteksi | isi halaman atau transaksi bisa diubah diam-diam |
| **Authentication** | lawan bicara benar pemilik nama yang dituju; biasanya hanya server yang dibuktikan (bagian 5 untuk dua arah) | MITM bisa menyamar sebagai server |

TLS **tidak** menjamin hal-hal berikut:

- **Situsnya jujur.** Situs phishing juga bisa punya certificate yang valid untuk domainnya sendiri. Ikon gembok berarti koneksinya aman, bukan pemiliknya bisa dipercaya.
- **Data aman setelah sampai.** Perlindungan berakhir di ujung koneksi TLS, yang bisa saja berupa CDN atau load balancer, bukan server aplikasi.
- **Metadata tersembunyi.** Penyadap tetap melihat alamat IP, ukuran dan waktu pengiriman data, dan umumnya nama situs lewat SNI (kecuali memakai Encrypted Client Hello).

### Posisi TLS di jaringan

TLS berada di antara protokol aplikasi dan TCP. Aplikasi mengirim data seperti biasa, lalu TLS mengenkripsinya sebelum diserahkan ke TCP:

```
HTTP, SMTP, IMAP, ...   ← protokol aplikasi
TLS                     ← enkripsi, integritas, autentikasi
TCP                     ← pengiriman data yang andal dan berurutan
IP                      ← pengalamatan dan routing
```

**HTTPS adalah HTTP di atas TLS**, biasanya di port 443. Protokol lain memakai pola yang sama, misalnya SMTPS, IMAPS, dan koneksi database. Untuk UDP ada varian **DTLS** (dipakai antara lain di WebRTC), sedangkan **QUIC**, dasar HTTP/3, memakai handshake TLS 1.3 di dalam protokolnya sendiri.

### Dua fase koneksi

1. **Handshake:** kedua pihak menyepakati algoritma dan key, dan server membuktikan identitasnya (bagian 2).
2. **Record protocol:** data aplikasi dipotong menjadi record, lalu tiap record dilindungi AEAD dengan key hasil handshake.

Pembagian ini memanfaatkan kelebihan masing-masing: kriptografi asimetris yang relatif mahal hanya dipakai di awal, sedangkan data dalam jumlah besar dilindungi kriptografi simetris yang cepat.

### Versi SSL dan TLS

| Versi | Tahun | Status |
|---|---|---|
| SSL 1.0 | – | tidak pernah dirilis, karena celah keamanan |
| SSL 2.0 | 1995 | dilarang (RFC 6176, 2011) |
| SSL 3.0 | 1996 | dilarang (RFC 7568, 2015), setelah serangan POODLE |
| TLS 1.0 | 1999 | deprecated (RFC 8996, 2021) |
| TLS 1.1 | 2006 | deprecated (RFC 8996, 2021) |
| TLS 1.2 | 2008 | masih aman jika dikonfigurasi benar: ECDHE dan AEAD |
| **TLS 1.3** | 2018 | **direkomendasikan**: algoritma lama dihapus, handshake lebih cepat (RFC 8446) |

Sisa artikel ini membahas TLS 1.3, kecuali disebutkan lain.

## 1. Apa yang dinegosiasikan di TLS 1.3

Di awal koneksi, klien dan server menyepakati tiga hal secara terpisah:

| Yang dinegosiasikan | Extension | Contoh nilai |
|---|---|---|
| **Group key exchange** | `supported_groups`, `key_share` | `x25519`, `secp256r1`, `X25519MLKEM768` |
| **Algoritma signature** | `signature_algorithms` | `ecdsa_secp256r1_sha256`, `rsa_pss_rsae_sha256`, `ed25519` |
| **Cipher suite** (AEAD + hash) | daftar cipher suite | `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256` |

Berbeda dari TLS 1.2, cipher suite TLS 1.3 **tidak lagi memuat key exchange dan signature**. Ketiganya dipilih terpisah, sehingga jumlah kombinasinya kecil dan semuanya aman.

## 2. Handshake langkah demi langkah

```mermaid
sequenceDiagram
    participant K as Klien
    participant S as Server
    K->>S: ClientHello<br/>+ key_share (public key X25519 klien)<br/>+ signature_algorithms, server_name (SNI)
    S->>K: ServerHello<br/>+ key_share (public key X25519 server)
    Note over K,S: Mulai di sini terenkripsi
    S->>K: EncryptedExtensions
    S->>K: Certificate
    S->>K: CertificateVerify
    S->>K: Finished
    K->>S: Finished
    K->>S: Data aplikasi (AEAD)
    S->>K: Data aplikasi (AEAD)
```

1. **`ClientHello`**: klien mengirim public key X25519 yang baru dibuat, daftar algoritma yang didukung, dan nama situs yang dituju (SNI).
2. **`ServerHello`**: server mengirim public key X25519-nya. Sejak titik ini kedua pihak bisa menghitung **shared secret** yang sama, lalu menurunkan key handshake dengan HKDF.
3. **Sisa handshake sudah terenkripsi**, termasuk certificate. Penyadap tidak bisa melihat certificate mana yang dikirim server (di TLS 1.2, certificate dikirim terbuka).
4. **`Certificate`**: server mengirim certificate chain (artikel kedua, bagian 3).
5. **`CertificateVerify`**: signature server, dengan private key milik certificate, atas hash transkrip handshake sejauh ini.
6. **`Finished`** dari kedua pihak: HMAC atas transkrip dengan key turunan shared secret, memastikan handshake tidak diubah.
7. Data aplikasi dilindungi AEAD dengan key yang diturunkan dari shared secret.

Seluruh proses hanya butuh **satu kali bolak-balik** (1-RTT) sebelum data aplikasi bisa dikirim.

## 3. X25519 dan certificate: dua tugas berbeda

X25519 dan certificate tidak berhubungan langsung: key X25519 **tidak pernah ada di dalam certificate** web. Keduanya hanya bertemu di handshake:

| | X25519 | Certificate |
|---|---|---|
| Tugas | key exchange: menyepakati shared secret | identitas: public key ini milik siapa |
| Key | **ephemeral**, dibuat baru tiap koneksi lalu dibuang | jangka panjang (bulanan), di-sign CA |
| Algoritma | X25519, atau hybrid `X25519MLKEM768` | signature: ECDSA P-256 atau RSA |
| Kelemahan jika berdiri sendiri | anonim, MITM bisa menukar public key | hanya bisa sign, tidak bisa menghasilkan shared secret |

### 3.1 Bagaimana keduanya diikat

Ikatannya ada di `CertificateVerify`. Signature itu dibuat atas hash transkrip, dan transkrip tersebut **memuat kedua public key X25519** dari `ClientHello` dan `ServerHello`. Klien lalu:

1. Memvalidasi certificate chain (artikel kedua, bagian 4). Hasilnya: public key di leaf benar milik `example.com`.
2. Memverifikasi `CertificateVerify` dengan public key leaf tersebut. Hasilnya: pemilik `example.com` benar-benar melihat dan menyetujui public key X25519 yang sama dengan yang diterima klien.

Jika MITM menukar public key X25519, transkripnya berubah dan signature tidak cocok lagi. Untuk membuat signature baru, MITM butuh private key dari certificate yang valid untuk domain itu, dan ia tidak memilikinya.

Ini pola yang disebut di artikel pertama (bagian 5): key exchange hampir selalu dipasangkan dengan signature. Certificate yang membuat signature itu bisa dipercaya. Tanpa certificate, signature hanya membuktikan "seseorang memegang key ini"; tanpa signature, certificate hanyalah record publik yang bisa disalin siapa pun.

### 3.2 Kenapa dipisah: forward secrecy

Key X25519 dibuang setelah koneksi selesai. Jika private key certificate bocor di kemudian hari, sesi lama yang sudah direkam **tetap tidak bisa didekripsi**; key yang bocor hanya bisa dipakai menyamar sebagai server mulai saat itu. Sifat ini disebut **forward secrecy**.

Bandingkan dengan TLS 1.2 yang memakai **RSA key exchange**: klien mengenkripsi secret sesi dengan public key RSA di certificate. Satu key yang sama dipakai untuk identitas *dan* kerahasiaan, sehingga satu kebocoran membuka semua sesi yang pernah direkam. Mode itu dihapus di TLS 1.3: key exchange selalu ephemeral.

Catatan: secara teknis key X25519 *bisa* dimasukkan ke certificate X.509 (RFC 8410 mendefinisikan OID-nya), tetapi Web PKI tidak memakainya, karena X25519 tidak bisa membuat signature untuk `CertificateVerify`.

### 3.3 Di mana lagi X25519 dipakai

X25519 dipakai setiap kali dua pihak butuh **shared secret lewat jalur terbuka**, hampir selalu untuk kemudian mengenkripsi data dengan symmetric cipher (AES-GCM atau ChaCha20-Poly1305). TLS hanya salah satunya:

| Di mana | Peran | Jenis key |
|---|---|---|
| **TLS 1.3** (HTTPS) | key exchange paling umum; browser kini memilih hybrid `X25519MLKEM768` | ephemeral, baru tiap koneksi |
| **SSH** | key exchange `curve25519-sha256`; OpenSSH versi baru memakai hybrid `mlkem768x25519-sha256` sebagai default | ephemeral |
| **WireGuard** | handshake berbasis Noise protocol | static (identitas) + ephemeral |
| **Signal / WhatsApp** | X3DH, kini PQXDH (ditambah ML-KEM), lalu Double Ratchet | identity key, prekey, dan ratchet key |
| **HPKE** (RFC 9180) | `DHKEM(X25519)` untuk mengenkripsi ke public key penerima; dasar dari MLS, Encrypted Client Hello, dan Oblivious HTTP | penerima static, pengirim ephemeral |
| **age** (enkripsi file) | key penerima default berupa X25519 | static |
| **libsodium** | `crypto_box` dan sealed box | static atau ephemeral |
| **Tor** | handshake sirkuit ntor | static + ephemeral |
| **libp2p** | handshake Noise, dipakai banyak jaringan peer-to-peer Web3 | ephemeral |

Di dunia Web3, perlu dibedakan: transaksi Ethereum dan enkripsi `devp2p` (ECIES) memakai **secp256k1**, bukan X25519. Fungsi lama MetaMask `eth_getEncryptionPublicKey` memakai `x25519-xsalsa20-poly1305`, tetapi sudah deprecated.

**Dua pola pemakaian:**

1. **Ephemeral (online):** kedua pihak hadir bersamaan, seperti TLS dan SSH. Pola ini memberi forward secrecy (bagian 3.2).
2. **Static recipient (offline):** mengenkripsi ke public key seseorang tanpa ia harus online, seperti age, HPKE, dan sealed box. Pengirim membuat key ephemeral, menggabungkannya dengan static key penerima, lalu menyertakan public key ephemeral itu di ciphertext.

**Kapan tidak memakai X25519:**

- **Untuk signature:** pakai Ed25519, kurva yang sama tetapi tugasnya berbeda (artikel pertama, bagian 5).
- **Sendirian:** X25519 anonim, jadi pasangkan dengan signature atau certificate, atau MITM bisa menukar key (bagian 3.1).
- **Output mentah sebagai key:** olah shared secret dengan KDF seperti HKDF lebih dulu.
- **Ancaman kuantum:** X25519 jebol oleh algoritma Shor; sistem baru memakai hybrid dengan ML-KEM (bagian 7).
- **Lingkungan dengan tuntutan compliance tertentu:** lingkungan FIPS lama sering mewajibkan ECDH P-256. Periksa aturan yang berlaku.

## 4. Certificate dan TLS tidak saling bergantung

TLS adalah pemakai certificate terbesar, tetapi keduanya standar yang terpisah.

- **X.509 mengatur isi certificate, TLS mengatur cara memakainya** (pesan `Certificate` dan `CertificateVerify`). X.509 (RFC 5280) berdiri sendiri, di luar TLS.
- **Certificate tanpa TLS:** code signing, S/MIME, PDF yang di-sign, attestation passkey, Sigstore (artikel kedua, bagian 9).
- **TLS tanpa certificate** (jarang, tetapi ada):
  - **PSK (pre-shared key):** kedua pihak sudah berbagi secret. Dipakai untuk session resumption di TLS 1.3 dan di perangkat IoT.
  - **Raw public key** (RFC 7250): public key dikirim tanpa certificate; klien harus sudah mengenal atau mem-pin key tersebut.
  - **Self-signed certificate:** secara teknis tetap certificate, tetapi tanpa CA yang menjamin, sehingga kepercayaannya diatur manual.

TLS butuh *suatu* cara untuk mengautentikasi lawan bicaranya, dan dalam praktiknya hampir selalu berupa certificate. Sebaliknya, certificate adalah format umum untuk mengikat key ke identitas, dan TLS hanya salah satu pemakainya.

## 5. mTLS: klien juga punya certificate

Di HTTPS biasa, hanya server yang membuktikan identitas, sedangkan klien biasanya login di level aplikasi. Pada **mutual TLS (mTLS)**, server meminta certificate (`CertificateRequest`), lalu klien juga mengirim `Certificate` dan `CertificateVerify`. Dipakai untuk:

- Komunikasi antar-service (service mesh seperti Istio dan Linkerd, atau SPIFFE/SPIRE).
- Arsitektur *zero trust*, perangkat IoT, dan API B2B (perbankan, open banking).

Certificate klien biasanya diterbitkan oleh CA privat milik organisasi (artikel kedua, bagian 9), bukan CA publik.

## 6. Jebakan yang sering terjadi

- **Mematikan verifikasi certificate:** `curl -k`, `verify=False` (Python `requests`), `InsecureSkipVerify: true` (Go), `NODE_TLS_REJECT_UNAUTHORIZED=0`. Key exchange dan enkripsinya tetap berjalan, tetapi tanpa validasi certificate kita tidak tahu sedang menyepakati key dengan siapa. MITM tinggal menyodorkan certificate apa saja. Solusi yang benar: tambahkan CA yang dibutuhkan ke trust store.
- **Masih mengizinkan TLS 1.0/1.1** atau cipher suite TLS 1.2 tanpa forward secrecy (RSA key exchange). Untuk layanan baru, cukup TLS 1.2 dengan ECDHE dan TLS 1.3.
- **Mengira certificate yang membuat koneksi terenkripsi.** Kerahasiaan datang dari key exchange dan AEAD; certificate hanya memastikan lawan bicaranya benar.

## 7. Post-quantum di TLS

Artikel pertama (bagian 8) menyebut key exchange dan signature sama-sama jebol oleh algoritma Shor. Di TLS, keduanya dimigrasi dengan urutan berbeda:

| | Key exchange | Certificate dan `CertificateVerify` |
|---|---|---|
| Ancaman *harvest now, decrypt later* | **ya**: data yang direkam hari ini bisa dibuka nanti | **tidak**: signature hanya perlu aman saat handshake berlangsung |
| Status | sudah berjalan: hybrid `X25519MLKEM768` dipakai browser dan layanan besar seperti Cloudflare | menyusul: ML-DSA di certificate masih dalam persiapan |
| Tantangan | public key ML-KEM-768 ±1,2 KB per arah | chain + `CertificateVerify` ML-DSA bisa menambah belasan KB (artikel kedua, bagian 11) |

Penyerang yang memecahkan signature bertahun-tahun kemudian tidak bisa memalsukan koneksi yang sudah lewat. Karena itu key exchange diganti lebih dulu, dan certificate menyusul.

## 8. Ringkasan

| Konsep | Peran di TLS 1.3 |
|---|---|
| **X25519 / X25519MLKEM768** | key exchange ephemeral, menghasilkan shared secret; juga dipakai di SSH, WireGuard, Signal, HPKE, age (bagian 3.3) |
| **HKDF** | menurunkan key handshake dan key data dari shared secret |
| **Certificate** | record yang di-sign CA: public key server milik nama ini |
| **`CertificateVerify`** | signature atas transkrip, mengikat key X25519 ke certificate |
| **`Finished`** | HMAC atas transkrip, memastikan handshake utuh |
| **AEAD** (AES-GCM, ChaCha20-Poly1305) | melindungi data aplikasi |
| **Forward secrecy** | key certificate yang bocor tidak membuka sesi lama |
| **mTLS** | klien juga diautentikasi dengan certificate |

Key exchange membuat koneksi **rahasia**. Certificate dan `CertificateVerify` memastikan koneksi itu **dengan pihak yang benar**. TLS butuh keduanya.
