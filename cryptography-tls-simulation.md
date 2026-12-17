# Simulasi TLS: dari Handshake sampai Koneksi Terbentuk

Praktik untuk [`cryptography-3.md`](cryptography-3.md), khusus mengikuti satu koneksi TLS 1.3 dari awal sampai data terenkripsi terkirim. Ada dua bagian besar:

- **Bagian 1–5:** handshake sungguhan dengan `openssl s_server` dan `openssl s_client`.
- **Bagian 6:** handshake yang disederhanakan, dikerjakan manual langkah demi langkah.

Topik lain seperti MITM, mTLS, PSK, dan post-quantum ada di [`cryptography-3-simulation.md`](cryptography-3-simulation.md).

## 0. Persiapan

Perintah diuji di Linux dengan OpenSSL 3.6.2.

```bash
openssl version
mkdir -p /tmp/crypto-lab-tls
cd /tmp/crypto-lab-tls
```

Siapkan **dua terminal** di folder `/tmp/crypto-lab-tls`: Terminal 1 untuk server, Terminal 2 untuk klien dan semua perintah lain. Server hanya mendengarkan di `127.0.0.1`. Semua key hanya untuk latihan.

Buat CA dan certificate server untuk `example.com`:

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.crt -days 30 -subj "/CN=Lab CA" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign"
printf 'basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:example.com\n' > server.ext
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout server.key -out server.csr -subj "/CN=example.com"
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -days 10 -extfile server.ext -out server.crt
```

## 1. Membentuk koneksi

Terminal 1. Biarkan server ini berjalan sampai bagian 5 selesai:

```bash
openssl s_server -accept 127.0.0.1:14433 -cert server.crt -key server.key -tls1_3
```

Terminal 2:

```bash
openssl s_client -connect 127.0.0.1:14433 -servername example.com -verify_hostname example.com -CAfile ca.crt -verify_return_error </dev/null 2>&1 | grep -E 'group|Temp Key|signature type|Verification|Cipher is'
```

| Baris di output | Artinya |
|---|---|
| `Negotiated TLS1.3 group` | key exchange yang disepakati |
| `Peer signature type` | algoritma signature di `CertificateVerify` |
| `Verification: OK` | certificate chain valid |
| `Cipher is` | cipher suite: AEAD + hash |

`-verify_return_error` membuat klien memutus handshake jika validasi gagal. Tanpa opsi ini, `s_client` tetap melanjutkan koneksi.

## 2. Melihat urutan pesan

```bash
openssl s_client -connect 127.0.0.1:14433 -servername example.com -CAfile ca.crt -msg </dev/null 2>&1 | grep 'Handshake \['
```

`>>>` dikirim klien, `<<<` diterima dari server:

| Urutan | Pesan | Arah | Terenkripsi? |
|---|---|---|---|
| 1 | `ClientHello` | klien → server | tidak |
| 2 | `ServerHello` | server → klien | tidak |
| 3 | `EncryptedExtensions` | server → klien | ya |
| 4 | `Certificate` | server → klien | ya |
| 5 | `CertificateVerify` | server → klien | ya |
| 6 | `Finished` | server → klien | ya |
| 7 | `Finished` | klien → server | ya |

Setelah pesan ke-7, koneksi TLS terbentuk. Server OpenSSL juga mengirim `NewSessionTicket` setelahnya, untuk session resumption; pesan itu bisa tidak terlihat di sini karena klien langsung menutup koneksi.

## 3. Membaca isi pesan

`-trace` menguraikan isi tiap pesan. Group dibatasi ke X25519 supaya public key-nya pendek:

```bash
openssl s_client -connect 127.0.0.1:14433 -servername example.com -CAfile ca.crt -groups X25519 -trace </dev/null > trace.txt 2>&1
less trace.txt
```

Public key X25519 klien (pertama) dan server (kedua), dikirim terbuka:

```bash
grep -A2 'extension_type=key_share' trace.txt
```

Jenis record di luar dan isi sebenarnya:

```bash
grep -E '^(Sent|Received)|^  Content Type|Inner Content Type' trace.txt
```

Sejak `EncryptedExtensions`, `Content Type` selalu `ApplicationData`, sedangkan jenis aslinya (`Inner Content Type`) ikut terenkripsi. Penyadap hanya melihat yang pertama; `openssl` bisa menampilkan keduanya karena ia memegang key-nya.

Dua hal yang tampak aneh tetapi normal: versi di header tertulis `TLS 1.2` dan ada `ChangeCipherSpec`. Keduanya hanya demi kompatibilitas dengan perangkat jaringan lama. Versi sebenarnya ada di extension `supported_versions`.

## 4. Mengirim data lewat koneksi

Terminal 2, kali ini tanpa `</dev/null` supaya koneksi tetap terbuka:

```bash
openssl s_client -connect 127.0.0.1:14433 -servername example.com -verify_hostname example.com -CAfile ca.crt -verify_return_error
```

1. Ketik `halo dari klien` di Terminal 2, lalu Enter. Teksnya muncul di Terminal 1.
2. Ketik `halo dari server` di Terminal 1, lalu Enter. Teksnya muncul di Terminal 2.
3. Ketik `Q` lalu Enter di Terminal 2 untuk menutup koneksi. Jangan mengetik `Q` di Terminal 1, karena itu menghentikan server.

Untuk melihat byte yang benar-benar dikirim ke jaringan, pakai `-debug`:

```bash
(sleep 1; echo "halo dari klien"; sleep 1) | openssl s_client -connect 127.0.0.1:14433 -servername example.com -CAfile ca.crt -debug > debug.txt 2>&1
grep -A4 '^write to' debug.txt | tail -12
```

Terminal 1 menampilkan `halo dari klien`, tetapi byte yang dikirim hanya berupa header `17 03 03` (`ApplicationData`), panjang record, dan ciphertext.

## 5. Handshake yang gagal

Koneksi hanya terbentuk jika kedua pihak sepakat dan certificate valid. Kedua perintah ini **harus gagal**.

Klien hanya mendukung TLS 1.2, sedangkan server hanya TLS 1.3:

```bash
openssl s_client -connect 127.0.0.1:14433 -CAfile ca.crt -tls1_2 </dev/null 2>&1 | grep -E 'alert|Cipher is'
```

Klien menuju `example.org`, tetapi certificate milik `example.com`:

```bash
openssl s_client -connect 127.0.0.1:14433 -servername example.org -verify_hostname example.org -CAfile ca.crt -verify_return_error </dev/null 2>&1 | grep -E 'verify error|verify failed'
```

Hentikan server di Terminal 1 dengan `Ctrl+C`.

## 6. Handshake manual (disederhanakan)

`s_client` mengerjakan semuanya otomatis. Di sini tiap langkah dikerjakan sendiri, dalam satu terminal. File berawalan `k-` milik klien, `s-` milik server.

```mermaid
sequenceDiagram
    participant K as Klien
    participant S as Server
    K->>S: public key X25519 klien (ClientHello)
    S->>K: public key X25519 server (ServerHello)
    Note over K,S: hitung shared secret, turunkan key dengan HKDF
    S->>K: certificate (Certificate)
    S->>K: signature atas transkrip (CertificateVerify)
    S->>K: HMAC atas transkrip (Finished)
    Note over K: periksa ketiganya
    K->>S: HMAC atas transkrip (Finished)
    K->>S: data terenkripsi
```

### 6.1 Key exchange

Masing-masing membuat key pair ephemeral, lalu bertukar public key:

```bash
openssl genpkey -algorithm X25519 -out k-x.key
openssl pkey -in k-x.key -pubout -out k-x.pub
openssl genpkey -algorithm X25519 -out s-x.key
openssl pkey -in s-x.key -pubout -out s-x.pub
```

Keduanya menghitung shared secret dari private key sendiri dan public key lawan:

```bash
openssl pkeyutl -derive -inkey k-x.key -peerkey s-x.pub -out k-ss
openssl pkeyutl -derive -inkey s-x.key -peerkey k-x.pub -out s-ss
cmp k-ss s-ss && echo "shared secret sama"
```

### 6.2 Menurunkan key

Transkrip adalah semua pesan sejauh ini. Hash-nya dimasukkan ke HKDF supaya key terikat ke handshake ini:

```bash
cat k-x.pub s-x.pub > transkrip1
H1=$(openssl dgst -sha256 -r transkrip1 | cut -d' ' -f1)
turunkan() { openssl kdf -keylen 32 -binary -kdfopt digest:SHA256 -kdfopt hexkey:$(xxd -p -c 64 $1) -kdfopt hexsalt:$H1 -kdfopt info:$2 HKDF | xxd -p -c 64; }
K_FIN_S=$(turunkan k-ss finished-server)
K_FIN_K=$(turunkan k-ss finished-klien)
K_ENC=$(turunkan k-ss enkripsi)
K_MAC=$(turunkan k-ss mac)
```

Satu shared secret menghasilkan beberapa key, satu untuk tiap keperluan. Server mendapatkan nilai yang sama dari `s-ss`:

```bash
[ "$K_ENC" = "$(turunkan s-ss enkripsi)" ] && echo "key sama"
```

### 6.3 `Certificate` dan `CertificateVerify`

Server menambahkan certificate ke transkrip, lalu menandatanganinya dengan private key certificate:

```bash
cat transkrip1 server.crt > transkrip2
openssl dgst -sha256 -sign server.key -out certverify.sig transkrip2
```

Klien memvalidasi certificate, lalu memverifikasi signature dengan public key di dalamnya:

```bash
openssl verify -CAfile ca.crt -purpose sslserver -verify_hostname example.com server.crt
openssl x509 -in server.crt -noout -pubkey > server.pub
openssl dgst -sha256 -verify server.pub -signature certverify.sig transkrip2
```

Hasilnya `server.crt: OK` dan `Verified OK`. Sekarang klien tahu public key X25519 itu benar dari `example.com`.

Coba jadi MITM yang menukar public key server. Transkrip yang dilihat klien berubah, sehingga verifikasi **harus gagal**:

```bash
openssl genpkey -algorithm X25519 -out m-x.key
openssl pkey -in m-x.key -pubout -out m-x.pub
cat k-x.pub m-x.pub server.crt > transkrip-mitm
openssl dgst -sha256 -verify server.pub -signature certverify.sig transkrip-mitm
```

### 6.4 `Finished`

Server mengirim HMAC atas transkrip, klien menghitung sendiri dan membandingkannya. Lalu sebaliknya:

```bash
cat transkrip2 certverify.sig > transkrip3
openssl dgst -sha256 -mac HMAC -macopt hexkey:$K_FIN_S -binary -out s-finished transkrip3
openssl dgst -sha256 -mac HMAC -macopt hexkey:$(turunkan k-ss finished-server) -binary transkrip3 | cmp - s-finished && echo "Finished server cocok"

cat transkrip3 s-finished > transkrip4
openssl dgst -sha256 -mac HMAC -macopt hexkey:$K_FIN_K -binary -out k-finished transkrip4
openssl dgst -sha256 -mac HMAC -macopt hexkey:$(turunkan s-ss finished-klien) -binary transkrip4 | cmp - k-finished && echo "Finished klien cocok"
```

Kedua pihak terbukti memegang key yang sama dan melihat handshake yang sama. **Koneksi terbentuk.**

### 6.5 Data aplikasi

`openssl enc` tidak mendukung AEAD, jadi AES-GCM diganti AES-256-CTR + HMAC (encrypt-then-MAC). Klien mengirim:

```bash
IV=$(openssl rand -hex 16)
printf 'GET /saldo' | openssl enc -aes-256-ctr -K $K_ENC -iv $IV -out data.ct
openssl dgst -sha256 -mac HMAC -macopt hexkey:$K_MAC -binary -out data.tag <(printf "$IV"; cat data.ct)
xxd data.ct
```

Server memeriksa tag lebih dulu, baru mendekripsi:

```bash
openssl dgst -sha256 -mac HMAC -macopt hexkey:$(turunkan s-ss mac) -binary <(printf "$IV"; cat data.ct) | cmp - data.tag && openssl enc -d -aes-256-ctr -K $(turunkan s-ss enkripsi) -iv $IV -in data.ct
```

Hasilnya `GET /saldo`.

### 6.6 Bedanya dengan TLS 1.3 sungguhan

| Di sini | TLS 1.3 |
|---|---|
| transkrip = file key dan certificate digabung | transkrip = semua pesan handshake utuh, termasuk daftar algoritma |
| satu kali HKDF | key schedule bertingkat dengan `HKDF-Expand-Label`; key handshake dan key data terpisah |
| certificate dikirim terbuka | certificate dan sisa handshake terenkripsi |
| key enkripsi sama untuk dua arah | key terpisah untuk tiap arah |
| AES-CTR + HMAC, IV acak | AEAD, nonce dari nomor urut record (mencegah replay dan pertukaran urutan) |

Versi manual ini hanya untuk belajar. Jangan dipakai untuk melindungi data sungguhan.

## 7. Bersihkan

```bash
cd /tmp
rm -r /tmp/crypto-lab-tls
```
