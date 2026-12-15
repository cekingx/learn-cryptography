# Simulasi Cryptography 3: TLS, Key Exchange, dan Certificate

Praktik untuk [`cryptography-3.md`](cryptography-3.md): menjalankan server dan klien TLS 1.3 di komputer sendiri.

## 0. Persiapan

Butuh OpenSSL **3.5 ke atas** untuk `X25519MLKEM768`. Perintah diuji di Linux dengan OpenSSL 3.6.2.

```bash
openssl version
mkdir -p /tmp/crypto-lab-3
cd /tmp/crypto-lab-3
```

Siapkan **dua terminal** di folder `/tmp/crypto-lab-3`:

- **Terminal 1** menjalankan server. Sebelum menjalankan server berikutnya, hentikan yang lama dengan `Ctrl+C`.
- **Terminal 2** menjalankan klien dan semua perintah lain.

Server hanya mendengarkan di `127.0.0.1`. Semua key hanya untuk latihan.

### 0.1 CA, certificate server, dan certificate klien

Versi ringkas tanpa intermediate. Penjelasan tiap langkah ada di [`cryptography-2-simulation.md`](cryptography-2-simulation.md).

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.crt -days 30 -subj "/CN=Lab CA" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign"
printf 'basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:example.com\n' > server.ext
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout server.key -out server.csr -subj "/CN=example.com"
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -days 10 -extfile server.ext -out server.crt
printf 'basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n' > klien.ext
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout klien.key -out klien.csr -subj "/CN=service-a"
openssl x509 -req -in klien.csr -CA ca.crt -CAkey ca.key -days 10 -extfile klien.ext -out klien.crt
```

## 1. Handshake TLS 1.3 (artikel bagian 1 dan 2)

Terminal 1:

```bash
openssl s_server -accept 127.0.0.1:14433 -cert server.crt -key server.key -tls1_3
```

Terminal 2:

```bash
openssl s_client -connect 127.0.0.1:14433 -servername example.com -verify_hostname example.com -CAfile ca.crt </dev/null 2>&1 | grep -E 'group|Temp Key|signature type|Verification|Cipher is'
```

| Baris di output | Artinya |
|---|---|
| `Negotiated TLS1.3 group` | key exchange yang dipakai |
| `Peer signature type` | algoritma signature di `CertificateVerify` |
| `Verification: OK` | certificate valid dan hostname cocok |
| `Cipher is` | cipher suite: AEAD + hash |

Ketiga pilihan dari artikel bagian 1 (group, signature, cipher suite) terlihat terpisah. Dengan server yang sama, pilih X25519 dan ChaCha20-Poly1305:

```bash
openssl s_client -connect 127.0.0.1:14433 -groups X25519 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -CAfile ca.crt </dev/null 2>&1 | grep -E 'group|Temp Key|signature type|Verification|Cipher is'
```

### 1.1 Urutan pesan

```bash
openssl s_client -connect 127.0.0.1:14433 -CAfile ca.crt -msg </dev/null 2>&1 | grep 'Handshake \['
```

Urutannya sama dengan diagram di artikel bagian 2: `ClientHello`, `ServerHello`, `EncryptedExtensions`, `Certificate`, `CertificateVerify`, `Finished` dari server, lalu `Finished` dari klien.

## 2. MITM dan validasi certificate (artikel bagian 3.1 dan 6)

MITM bisa membuat certificate sendiri untuk `example.com`, tetapi tidak bisa membuatnya di-sign CA kita:

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout mitm.key -out mitm.crt -days 10 -subj "/CN=example.com" -addext "subjectAltName=DNS:example.com"
```

Terminal 1:

```bash
openssl s_server -accept 127.0.0.1:14433 -cert mitm.crt -key mitm.key -tls1_3
```

Terminal 2, klien yang memvalidasi certificate. Koneksi **harus gagal**:

```bash
openssl s_client -connect 127.0.0.1:14433 -verify_hostname example.com -CAfile ca.crt -verify_return_error </dev/null 2>&1 | grep -E 'verify error|verify failed|Cipher is'
```

Klien yang tidak menghentikan koneksi saat validasi gagal, mirip `curl -k`:

```bash
openssl s_client -connect 127.0.0.1:14433 </dev/null 2>&1 | grep -E 'verify error|verify failed|Cipher is'
```

Hanya koneksi pertama yang memuat `certificate verify failed`, tanda klien memutus handshake. (`Cipher is` tetap muncul di keduanya karena cipher dipilih sebelum certificate diperiksa.)

Koneksi kedua tetap **terenkripsi** dengan cipher yang kuat, tetapi lawan bicaranya penyerang. Enkripsi tanpa validasi certificate tidak melindungi dari MITM.

## 3. Forward secrecy (artikel bagian 3.2)

Terminal 1:

```bash
openssl s_server -accept 127.0.0.1:14433 -cert server.crt -key server.key -tls1_3
```

Terminal 2, dua koneksi ke server dengan certificate yang sama:

```bash
openssl s_client -connect 127.0.0.1:14433 -CAfile ca.crt -keylogfile sesi1.log </dev/null >/dev/null 2>&1
openssl s_client -connect 127.0.0.1:14433 -CAfile ca.crt -keylogfile sesi2.log </dev/null >/dev/null 2>&1
grep CLIENT_TRAFFIC_SECRET_0 sesi1.log sesi2.log
```

Secret tiap sesi berbeda meski private key certificate-nya sama, karena key exchange selalu ephemeral. Untuk mendekripsi rekaman trafik, Wireshark butuh file key log ini; `server.key` saja tidak cukup.

## 4. mTLS (artikel bagian 5)

Terminal 1:

```bash
openssl s_server -accept 127.0.0.1:14433 -cert server.crt -key server.key -tls1_3 -CAfile ca.crt -Verify 1 -verify_return_error
```

Terminal 2, klien dengan certificate:

```bash
sleep 1 | openssl s_client -connect 127.0.0.1:14433 -CAfile ca.crt -cert klien.crt -key klien.key 2>&1 | grep -E 'Verification|Cipher is|alert'
```

Klien tanpa certificate **harus ditolak** (`alert certificate required`):

```bash
sleep 1 | openssl s_client -connect 127.0.0.1:14433 -CAfile ca.crt 2>&1 | grep -E 'Verification|Cipher is|alert'
```

Pada koneksi yang ditolak, `Cipher is` tetap muncul: di TLS 1.3 klien menyelesaikan handshake lebih dulu, baru menerima penolakan dari server.

## 5. TLS tanpa certificate: PSK (artikel bagian 4)

Di Terminal 2, buat secret bersama:

```bash
openssl rand -hex 32 > psk.txt
```

Terminal 1:

```bash
openssl s_server -accept 127.0.0.1:14433 -nocert -psk $(cat psk.txt) -tls1_3
```

Terminal 2, klien dengan PSK yang benar, lalu klien dengan PSK yang salah (**harus gagal**):

```bash
openssl s_client -connect 127.0.0.1:14433 -psk $(cat psk.txt) -tls1_3 </dev/null 2>&1 | grep -E 'no peer|Cipher is|alert|error'
openssl s_client -connect 127.0.0.1:14433 -psk $(openssl rand -hex 32) -tls1_3 </dev/null 2>&1 | grep -E 'no peer|Cipher is|alert|error'
```

Koneksi pertama berhasil dengan `no peer certificate available`: autentikasinya datang dari PSK.

## 6. Post-quantum di TLS (artikel bagian 7)

### 6.1 Hybrid X25519MLKEM768

Terminal 1, server yang hanya menerima hybrid:

```bash
openssl s_server -accept 127.0.0.1:14433 -cert server.crt -key server.key -tls1_3 -groups X25519MLKEM768
```

Terminal 2, klien hybrid berhasil, lalu klien X25519 saja **harus gagal** karena tidak ada group yang sama:

```bash
openssl s_client -connect 127.0.0.1:14433 -groups X25519MLKEM768 -CAfile ca.crt </dev/null 2>&1 | grep -E 'group|Verification|Cipher is|alert'
openssl s_client -connect 127.0.0.1:14433 -groups X25519 -CAfile ca.crt </dev/null 2>&1 | grep -E 'group|Cipher is|alert'
```

### 6.2 Hybrid langkah demi langkah

```mermaid
sequenceDiagram
    participant K as Klien
    participant S as Server
    Note over K: buat key pair ML-KEM dan X25519
    K->>S: public key ML-KEM + public key X25519 (1216 byte)
    Note over S: encap → ss1<br/>X25519 → ss2
    S->>K: ciphertext ML-KEM + public key X25519 (1120 byte)
    Note over K: decap → ss1<br/>X25519 → ss2
    Note over K,S: HKDF(ss1 || ss2)
```

Klien membuat dua key pair, server membuat satu key pair X25519:

```bash
openssl genpkey -algorithm ML-KEM-768 -out k-kem.key
openssl pkey -in k-kem.key -pubout -out k-kem.pub
openssl genpkey -algorithm X25519 -out k-x.key
openssl pkey -in k-x.key -pubout -out k-x.pub
openssl genpkey -algorithm X25519 -out s-x.key
openssl pkey -in s-x.key -pubout -out s-x.pub
```

Server menghitung `ss1` dan `ss2`:

```bash
openssl pkeyutl -encap -pubin -inkey k-kem.pub -out kem.ct -secret s-ss1
openssl pkeyutl -derive -inkey s-x.key -peerkey k-x.pub -out s-ss2
```

Klien menghitung nilai yang sama:

```bash
openssl pkeyutl -decap -inkey k-kem.key -in kem.ct -secret k-ss1
openssl pkeyutl -derive -inkey k-x.key -peerkey s-x.pub -out k-ss2
```

Gabungkan (`cat` adalah operasi `||`), lalu jalankan HKDF-Extract:

```bash
cat s-ss1 s-ss2 > s-ss
cat k-ss1 k-ss2 > k-ss
SALT=$(printf '%064d' 0)
openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt mode:EXTRACT_ONLY -kdfopt hexkey:$(xxd -p -c 64 s-ss) -kdfopt hexsalt:$SALT HKDF
openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt mode:EXTRACT_ONLY -kdfopt hexkey:$(xxd -p -c 64 k-ss) -kdfopt hexsalt:$SALT HKDF
```

Kedua hasil sama. Penyerang harus mendapatkan `ss1` **dan** `ss2` untuk menghitungnya.

Ada dua penyederhanaan: salt di sini nol, sedangkan TLS menurunkannya dari key schedule; dan tidak ada certificate, sehingga versi manual ini masih bisa di-MITM.

### 6.3 Certificate ML-DSA

```bash
openssl req -x509 -newkey ML-DSA-44 -nodes -keyout pq.key -out pq.crt -days 10 -subj "/CN=example.com" -addext "subjectAltName=DNS:example.com"
```

Terminal 1:

```bash
openssl s_server -accept 127.0.0.1:14433 -cert pq.crt -key pq.key -tls1_3
```

Terminal 2. Certificate ini self-signed, jadi dipercaya langsung lewat `-CAfile`:

```bash
openssl s_client -connect 127.0.0.1:14433 -verify_hostname example.com -CAfile pq.crt </dev/null 2>&1 | grep -E 'group|signature type|Verification|handshake has read'
```

Sekarang key exchange **dan** signature sama-sama post-quantum. Public key dan signature ML-DSA membuat data handshake dari server jauh lebih besar; untuk membandingkan, jalankan server bagian 1 lagi dan lihat baris `handshake has read`.

## 7. Yang tidak bisa disimulasikan dengan OpenSSL CLI

SSH, WireGuard, Signal, dan age (artikel bagian 3.3) memakai X25519 di protokol masing-masing, jadi butuh tool masing-masing. Contohnya, `ssh -v user@host` menampilkan key exchange yang dipakai di baris `kex: algorithm`.

## 8. Bersihkan

Hentikan server di Terminal 1 dengan `Ctrl+C`, lalu di kedua terminal pindah dari folder lab. Di Terminal 2:

```bash
cd /tmp
rm -r /tmp/crypto-lab-3
```
