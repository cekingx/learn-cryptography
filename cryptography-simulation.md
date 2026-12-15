# Simulasi Cryptography 1: dari Hashing sampai Post-Quantum

Praktik untuk [`cryptography.md`](cryptography.md) memakai OpenSSL CLI. Nomor bagian artikel yang dipraktikkan disebut di tiap judul.

## 0. Persiapan

Butuh OpenSSL **3.5 ke atas** (ML-KEM, ML-DSA, dan SLH-DSA baru tersedia di versi itu) serta `xxd`. Perintah diuji di Linux dengan OpenSSL 3.6.2.

```bash
openssl version
mkdir -p /tmp/crypto-lab-1
cd /tmp/crypto-lab-1
```

Jalankan semua blok berurutan di terminal yang sama. Semua key di sini hanya untuk latihan: jangan dipakai di sistem nyata dan jangan di-commit ke git.

## 1. Hashing (artikel bagian 2)

```bash
printf 'halo' | openssl dgst -sha256
printf 'halp' | openssl dgst -sha256
printf 'halo' | openssl dgst -keccak-256
```

Beda satu huruf menghasilkan hash yang sama sekali lain. SHA-256 dan Keccak-256 sama-sama menghasilkan 32 byte, tetapi nilainya berbeda.

### 1.1 Password hashing (artikel bagian 2.1)

Password sama, salt berbeda:

```bash
openssl kdf -keylen 32 -kdfopt pass:rahasia -kdfopt hexsalt:$(openssl rand -hex 16) -kdfopt iter:2 -kdfopt memcost:19456 -kdfopt lanes:1 ARGON2ID
openssl kdf -keylen 32 -kdfopt pass:rahasia -kdfopt hexsalt:$(openssl rand -hex 16) -kdfopt iter:2 -kdfopt memcost:19456 -kdfopt lanes:1 ARGON2ID
```

Hasilnya berbeda karena salt-nya berbeda. Parameternya mengikuti rekomendasi OWASP di artikel: 19 MiB, 2 iterasi, paralelisme 1.

Bandingkan PBKDF2 dengan 1 iterasi dan 600.000 iterasi:

```bash
time openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt pass:rahasia -kdfopt salt:saltsalt -kdfopt iter:1 PBKDF2
time openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt pass:rahasia -kdfopt salt:saltsalt -kdfopt iter:600000 PBKDF2
```

Selisih waktunya adalah biaya tambahan yang harus dibayar penyerang untuk **setiap** tebakan. scrypt juga tersedia:

```bash
openssl kdf -keylen 32 -kdfopt pass:rahasia -kdfopt salt:saltsalt -kdfopt n:16384 -kdfopt r:8 -kdfopt p:1 SCRYPT
```

## 2. MAC (artikel bagian 3)

```bash
KEY=$(openssl rand -hex 32)
printf 'transfer 100' > pesan.txt
printf 'transfer 900' > palsu.txt
openssl mac -digest SHA256 -macopt hexkey:$KEY -in pesan.txt HMAC
openssl mac -digest SHA256 -macopt hexkey:$KEY -in pesan.txt HMAC
openssl mac -digest SHA256 -macopt hexkey:$KEY -in palsu.txt HMAC
openssl mac -digest SHA256 -macopt hexkey:$(openssl rand -hex 32) -in pesan.txt HMAC
```

Dua tag pertama sama. Tag ketiga berbeda karena pesannya diubah, dan tag keempat berbeda karena key-nya lain. Penyerang tanpa `KEY` tidak bisa membuat tag yang cocok untuk `palsu.txt`.

MAC tanpa hash, yaitu CMAC (dari AES) dan Poly1305:

```bash
openssl mac -cipher AES-256-CBC -macopt hexkey:$KEY -in pesan.txt CMAC
openssl mac -macopt hexkey:$(openssl rand -hex 32) -in pesan.txt Poly1305
```

Key Poly1305 hanya boleh dipakai untuk **satu** pesan. Di ChaCha20-Poly1305, key sekali pakai ini dibuat otomatis dari key dan nonce.

## 3. Signature (artikel bagian 4)

### 3.1 Ed25519

```bash
openssl genpkey -algorithm ED25519 -out ed.key
openssl pkey -in ed.key -pubout -out ed.pub
openssl pkeyutl -sign -rawin -in pesan.txt -inkey ed.key -out ed.sig
wc -c ed.sig
openssl pkeyutl -verify -rawin -in pesan.txt -pubin -inkey ed.pub -sigfile ed.sig
```

Signature-nya 64 byte dan verifikasi berhasil hanya dengan public key. Sekarang pesan yang diubah, yang **harus gagal**:

```bash
openssl pkeyutl -verify -rawin -in palsu.txt -pubin -inkey ed.pub -sigfile ed.sig
```

### 3.2 ECDSA di secp256k1 dan P-256

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp256k1 -out k1.key
openssl pkey -in k1.key -pubout -out k1.pub
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out r1.key
openssl pkey -in r1.key -pubout -out r1.pub
openssl dgst -sha256 -sign k1.key -out k1.sig pesan.txt
openssl dgst -sha256 -verify k1.pub -signature k1.sig pesan.txt
openssl dgst -sha256 -sign r1.key -out r1.sig pesan.txt
openssl dgst -sha256 -verify r1.pub -signature r1.sig pesan.txt
```

Signature dari satu kurva **harus gagal** diverifikasi dengan key dari kurva lain:

```bash
openssl dgst -sha256 -verify r1.pub -signature k1.sig pesan.txt
```

Lihat nilai `r` dan `s` dari dua signature atas pesan yang sama:

```bash
openssl asn1parse -inform DER -in k1.sig
openssl dgst -sha256 -sign k1.key -out k1b.sig pesan.txt
openssl asn1parse -inform DER -in k1b.sig
```

Keduanya valid tetapi berbeda, karena ECDSA memakai nilai acak `k` baru tiap kali. Jika `k` terulang untuk pesan berbeda, private key bocor. Ed25519 deterministik, sehingga tidak bergantung pada nilai acak saat signing.

### 3.3 Address Ethereum dari public key

Private key `1` dipakai agar hasilnya bisa dicek (key ini publik, **jangan kirim aset ke sana**):

```bash
D=$(printf '%064d' 1)
printf "302e0201010420${D}a00706052b8104000a" | xxd -r -p | openssl pkey -inform DER -out eth.key
openssl pkey -in eth.key -pubout -outform DER | tail -c 64 | openssl dgst -keccak-256 -binary | tail -c 20 | xxd -p
```

Hasilnya harus `7e5f4552091a69125d5dfcb7b8c2659029395bdf`. Urutannya sesuai artikel: ambil public key mentah 64 byte, hash dengan Keccak-256, lalu ambil 20 byte terakhir.

## 4. Key exchange (artikel bagian 5)

```bash
openssl genpkey -algorithm X25519 -out alice.key
openssl pkey -in alice.key -pubout -out alice.pub
openssl genpkey -algorithm X25519 -out bob.key
openssl pkey -in bob.key -pubout -out bob.pub
openssl pkeyutl -derive -inkey alice.key -peerkey bob.pub -out alice.ss
openssl pkeyutl -derive -inkey bob.key -peerkey alice.pub -out bob.ss
xxd -p -c 32 alice.ss
xxd -p -c 32 bob.ss
```

Kedua nilai sama, padahal yang dipertukarkan hanya public key. Olah dulu dengan HKDF sebelum dipakai sebagai key enkripsi:

```bash
openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt hexkey:$(xxd -p -c 32 alice.ss) -kdfopt info:lab-enkripsi HKDF
openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt hexkey:$(xxd -p -c 32 alice.ss) -kdfopt info:lab-mac HKDF
```

`info` yang berbeda menghasilkan key berbeda dari secret yang sama, jadi satu shared secret bisa diturunkan menjadi beberapa key.

## 5. Encryption (artikel bagian 6)

### 5.1 Kenapa butuh AEAD

AES-CTR hanya mengenkripsi, tanpa MAC. Penyerang bisa mengubah ciphertext **tanpa tahu key**:

```bash
IV=$(openssl rand -hex 16)
openssl enc -aes-256-ctr -K $KEY -iv $IV -in pesan.txt -out ctr.bin
B=$(tail -c +10 ctr.bin | head -c 1 | xxd -p)
head -c 9 ctr.bin > ctr-ubah.bin
printf '%02x' $((0x$B ^ 8)) | xxd -r -p >> ctr-ubah.bin
tail -c +11 ctr.bin >> ctr-ubah.bin
openssl enc -d -aes-256-ctr -K $KEY -iv $IV -in ctr-ubah.bin; echo
```

`transfer 100` berubah menjadi `transfer 900` tanpa error apa pun.

### 5.2 AES-GCM

`openssl enc` tidak mendukung mode AEAD, jadi dipakai `openssl cms`:

```bash
openssl cms -encrypt -aes-256-gcm -secretkey $KEY -secretkeyid 01 -outform DER -in pesan.txt -out gcm.der
openssl cms -decrypt -inform DER -secretkey $KEY -secretkeyid 01 -in gcm.der; echo
```

Ubah satu bit di byte terakhir, yang merupakan bagian dari tag. Dekripsi **harus gagal**:

```bash
B=$(tail -c 1 gcm.der | xxd -p)
head -c -1 gcm.der > gcm-ubah.der
printf '%02x' $((0x$B ^ 1)) | xxd -r -p >> gcm-ubah.der
openssl cms -decrypt -inform DER -secretkey $KEY -secretkeyid 01 -in gcm-ubah.der -out hasil.txt
```

ChaCha20-Poly1305 dipraktikkan lewat TLS di [`cryptography-3-simulation.md`](cryptography-3-simulation.md).

### 5.3 RSA-OAEP

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa.key
openssl pkey -in rsa.key -pubout -out rsa.pub
openssl pkeyutl -encrypt -pubin -inkey rsa.pub -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256 -in pesan.txt -out rsa.bin
openssl pkeyutl -decrypt -inkey rsa.key -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256 -in rsa.bin; echo
```

Dengan RSA 2048 dan SHA-256, pesan maksimal 190 byte. Pesan 191 byte **harus gagal**, dan itulah sebabnya RSA dipakai untuk membungkus key, bukan data besar:

```bash
head -c 191 /dev/zero > besar.bin
openssl pkeyutl -encrypt -pubin -inkey rsa.pub -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256 -in besar.bin -out besar.enc
```

## 6. Post-quantum (artikel bagian 8)

### 6.1 ML-KEM-768

Penerima membuat key pair, lalu pengirim melakukan *encapsulate* ke public key-nya:

```bash
openssl genpkey -algorithm ML-KEM-768 -out kem.key
openssl pkey -in kem.key -pubout -out kem.pub
openssl pkeyutl -encap -pubin -inkey kem.pub -out kem.ct -secret kem-pengirim.ss
openssl pkeyutl -decap -inkey kem.key -in kem.ct -secret kem-penerima.ss
wc -c kem.ct
xxd -p -c 32 kem-pengirim.ss
xxd -p -c 32 kem-penerima.ss
```

Ciphertext-nya 1088 byte dan kedua secret sama. Penggabungannya dengan X25519 dipraktikkan di simulasi ketiga.

### 6.2 ML-DSA dan SLH-DSA

```bash
openssl genpkey -algorithm ML-DSA-44 -out mldsa.key
openssl pkey -in mldsa.key -pubout -out mldsa.pub
openssl pkeyutl -sign -rawin -in pesan.txt -inkey mldsa.key -out mldsa.sig
openssl pkeyutl -verify -rawin -in pesan.txt -pubin -inkey mldsa.pub -sigfile mldsa.sig
openssl genpkey -algorithm SLH-DSA-SHA2-128s -out slh.key
openssl pkey -in slh.key -pubout -out slh.pub
openssl pkeyutl -sign -rawin -in pesan.txt -inkey slh.key -out slh.sig
openssl pkeyutl -verify -rawin -in pesan.txt -pubin -inkey slh.pub -sigfile slh.sig
wc -c ed.sig mldsa.sig slh.sig
```

| Algoritma | Ukuran signature |
|---|---|
| Ed25519 | 64 byte |
| ML-DSA-44 | 2.420 byte |
| SLH-DSA-SHA2-128s | 7.856 byte |

## 7. Yang tidak bisa disimulasikan dengan OpenSSL CLI

| Topik | Alternatif |
|---|---|
| bcrypt | `htpasswd -B` (Apache) atau library bahasa pemrograman |
| HPKE | hanya lewat C API OpenSSL, bukan CLI |
| `ecrecover` | library Ethereum, mis. Foundry atau `ethers` |

## 8. Bersihkan

```bash
cd /tmp
rm -r /tmp/crypto-lab-1
```
