# Simulasi Cryptography 2: PKI dan Certificate

Praktik untuk [`cryptography-2.md`](cryptography-2.md): membangun CA sendiri, menerbitkan certificate, lalu mencoba kasus yang valid dan yang harus ditolak.

## 0. Persiapan

Butuh OpenSSL **3.5 ke atas** untuk bagian post-quantum. Perintah diuji di Linux dengan OpenSSL 3.6.2.

```bash
openssl version
mkdir -p /tmp/crypto-lab-2
cd /tmp/crypto-lab-2
```

Jalankan semua blok berurutan di terminal yang sama. CA ini hanya untuk latihan: **jangan pasang `root.crt` di trust store sistem atau browser**, dan jangan commit private key ke git.

Chain yang dibangun, dengan susunan algoritma yang sama seperti contoh di artikel bagian 2.1:

```mermaid
flowchart TD
    R["Root CA<br/>RSA 4096, self-signed"] -->|"sign: sha256WithRSAEncryption"| I["Intermediate CA<br/>ECDSA P-384"]
    I -->|"sign: ecdsa-with-SHA384"| L["Leaf: example.com<br/>ECDSA P-256"]
```

## 1. Membangun chain of trust (artikel bagian 3 dan 5)

### 1.1 Root CA

```bash
openssl req -x509 -newkey rsa:4096 -nodes -keyout root.key -out root.crt -days 3650 -sha256 -subj "/CN=Lab Root CA" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
```

### 1.2 Intermediate CA

```bash
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout int.key -out int.csr -subj "/CN=Lab Intermediate CA"
cat > int.ext <<'EXT'
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
EXT
openssl x509 -req -in int.csr -CA root.crt -CAkey root.key -sha256 -days 1825 -extfile int.ext -out int.crt
```

`pathlen:0` berarti intermediate ini hanya boleh menerbitkan leaf, bukan CA lain.

### 1.3 Leaf

Pemilik situs membuat key dan CSR, lalu CSR-nya diperiksa:

```bash
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout leaf.key -out leaf.csr -subj "/CN=example.com"
openssl req -in leaf.csr -noout -verify -subject
```

Hasil `verify OK` membuktikan pemohon memegang private key yang cocok. CA lalu menerbitkan certificate. CA-lah yang menentukan isi extension:

```bash
cat > leaf.ext <<'EXT'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:example.com,DNS:*.example.com
EXT
openssl x509 -req -in leaf.csr -CA int.crt -CAkey int.key -sha384 -days 90 -extfile leaf.ext -out leaf.crt
```

## 2. Membaca isi certificate (artikel bagian 2)

```bash
openssl x509 -in leaf.crt -noout -text
```

Bandingkan **Public Key Algorithm** (milik pemilik) dengan **Signature Algorithm** (milik issuer):

```bash
openssl x509 -in root.crt -noout -text | grep -E 'Signature Algorithm|Public Key Algorithm|Public-Key'
openssl x509 -in int.crt -noout -text | grep -E 'Signature Algorithm|Public Key Algorithm|Public-Key'
openssl x509 -in leaf.crt -noout -text | grep -E 'Signature Algorithm|Public Key Algorithm|Public-Key'
```

Signature tiap certificate cocok dengan jenis key satu tingkat di atasnya.

PEM adalah DER yang di-base64. Kedua hash berikut sama:

```bash
openssl x509 -in leaf.crt -outform DER | openssl dgst -sha256
sed '/-----/d' leaf.crt | base64 -d | openssl dgst -sha256
```

## 3. Validasi certificate (artikel bagian 4)

Kasus valid, hasilnya `leaf.crt: OK`:

```bash
openssl verify -CAfile root.crt -untrusted int.crt -purpose sslserver -verify_hostname example.com leaf.crt
```

Semua kasus berikut **harus gagal**.

**Intermediate tidak disertakan** (`unable to get local issuer certificate`):

```bash
openssl verify -CAfile root.crt leaf.crt
```

**Hostname tidak cocok** (`hostname mismatch`):

```bash
openssl verify -CAfile root.crt -untrusted int.crt -verify_hostname evil.com leaf.crt
```

**Expired**, disimulasikan dengan waktu verifikasi 100 hari ke depan (`certificate has expired`):

```bash
openssl verify -CAfile root.crt -untrusted int.crt -attime $(($(date +%s) + 100 * 86400)) leaf.crt
```

**EKU tidak cocok**, certificate server dipakai sebagai klien (`unsuitable certificate purpose`):

```bash
openssl verify -CAfile root.crt -untrusted int.crt -purpose sslclient leaf.crt
```

**Leaf dipakai sebagai CA** (`invalid CA certificate`). Signature-nya valid, tetapi `leaf.crt` bertanda `CA:FALSE`:

```bash
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout palsu.key -out palsu.csr -subj "/CN=bank.example"
openssl x509 -req -in palsu.csr -CA leaf.crt -CAkey leaf.key -days 30 -out palsu.crt
cat int.crt leaf.crt > chain-palsu.pem
openssl verify -CAfile root.crt -untrusted chain-palsu.pem palsu.crt
```

**Self-signed** (artikel bagian 2.2). Siapa pun bisa membuatnya dengan nama apa pun:

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout self.key -out self.crt -days 30 -subj "/CN=example.com" -addext "subjectAltName=DNS:example.com"
openssl verify -CAfile root.crt self.crt
```

### 3.1 Wildcard hanya mencakup satu label

Perintah pertama berhasil, perintah kedua **harus gagal**:

```bash
openssl verify -CAfile root.crt -untrusted int.crt -verify_hostname api.example.com leaf.crt
openssl verify -CAfile root.crt -untrusted int.crt -verify_hostname a.b.example.com leaf.crt
```

## 4. Revocation (artikel bagian 6)

Siapkan database kecil milik CA, lalu catat leaf sebagai certificate yang valid:

```bash
touch index.txt
echo 01 > crlnumber
cat > ca.cnf <<'CNF'
[ca]
default_ca = lab
[lab]
database = index.txt
crlnumber = crlnumber
default_md = sha384
default_crl_days = 7
CNF
openssl ca -config ca.cnf -cert int.crt -keyfile int.key -valid leaf.crt
```

### 4.1 OCSP sebelum di-revoke

Verifier membuat request, lalu CA menjawab dengan response yang di-sign:

```bash
openssl ocsp -issuer int.crt -cert leaf.crt -no_nonce -reqout req.der
openssl ocsp -index index.txt -CA int.crt -rsigner int.crt -rkey int.key -reqin req.der -respout resp.der
openssl ocsp -respin resp.der -issuer int.crt -cert leaf.crt -CAfile root.crt -verify_other int.crt -no_nonce
```

Statusnya `leaf.crt: good`.

### 4.2 Revoke, lalu cek lewat CRL dan OCSP

```bash
openssl ca -config ca.cnf -cert int.crt -keyfile int.key -revoke leaf.crt -crl_reason keyCompromise
openssl ca -config ca.cnf -cert int.crt -keyfile int.key -gencrl -out int.crl
openssl crl -in int.crl -noout -text | grep -A 4 'Revoked Certificates'
```

Verifikasi dengan CRL **harus gagal** (`certificate revoked`):

```bash
openssl verify -crl_check -CRLfile int.crl -CAfile root.crt -untrusted int.crt leaf.crt
```

OCSP sekarang menjawab `revoked`:

```bash
openssl ocsp -index index.txt -CA int.crt -rsigner int.crt -rkey int.key -reqin req.der -respout resp2.der
openssl ocsp -respin resp2.der -issuer int.crt -cert leaf.crt -CAfile root.crt -verify_other int.crt -no_nonce
```

Tanpa pengecekan revocation, certificate yang sama masih **diterima**:

```bash
openssl verify -CAfile root.crt -untrusted int.crt leaf.crt
```

Inilah bahaya verifier yang melewati pengecekan revocation, dan alasan industri memperpendek validity period.

## 5. Pinning public key (artikel bagian 8)

Pin adalah hash dari SPKI. Perpanjang certificate dengan key yang sama, lalu bandingkan:

```bash
openssl x509 -req -in leaf.csr -CA int.crt -CAkey int.key -sha384 -days 90 -extfile leaf.ext -out leaf-baru.crt
openssl x509 -in leaf.crt -noout -fingerprint -sha256
openssl x509 -in leaf-baru.crt -noout -fingerprint -sha256
openssl x509 -in leaf.crt -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | base64
openssl x509 -in leaf-baru.crt -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | base64
```

Fingerprint certificate berubah, tetapi pin public key tetap. Karena itu pin dipasang ke public key, bukan ke certificate leaf.

## 6. Certificate di luar TLS: S/MIME (artikel bagian 9)

```bash
cat > email.ext <<'EXT'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=emailProtection
subjectAltName=email:alice@example.com
EXT
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout alice.key -out alice.csr -subj "/CN=Alice"
openssl x509 -req -in alice.csr -CA int.crt -CAkey int.key -sha384 -days 90 -extfile email.ext -out alice.crt
printf 'Dokumen resmi\n' > dokumen.txt
openssl cms -sign -in dokumen.txt -signer alice.crt -inkey alice.key -certfile int.crt -out dokumen.eml
openssl cms -verify -in dokumen.eml -CAfile root.crt
```

Isi yang diubah **harus gagal** diverifikasi:

```bash
sed 's/Dokumen resmi/Dokumen palsu/' dokumen.eml > dokumen-ubah.eml
openssl cms -verify -in dokumen-ubah.eml -CAfile root.crt
```

OpenSSL tetap menampilkan isinya sebelum melaporkan `CMS Verification failure`. Yang menentukan adalah status verifikasinya, bukan munculnya teks.

## 7. Certificate post-quantum (artikel bagian 11)

```bash
openssl req -x509 -newkey ML-DSA-44 -nodes -keyout pq.key -out pq.crt -days 30 -subj "/CN=example.com" -addext "subjectAltName=DNS:example.com"
openssl x509 -in self.crt -outform DER | wc -c
openssl x509 -in pq.crt -outform DER | wc -c
```

Certificate ML-DSA-44 sekitar 4 KB, sedangkan ECDSA P-256 hanya beberapa ratus byte. Selisih ini berlipat di seluruh chain.

## 8. Melihat certificate situs nyata (opsional, butuh internet)

```bash
openssl s_client -connect example.com:443 -servername example.com -showcerts </dev/null 2>/dev/null > situs.txt
openssl x509 -in situs.txt -noout -subject -issuer -dates
openssl x509 -in situs.txt -noout -ext subjectAltName,ct_precert_scts
```

Bagian `CT Precertificate SCTs` adalah bukti certificate sudah dicatat di log Certificate Transparency (artikel bagian 7).

## 9. Yang tidak bisa disimulasikan dengan OpenSSL CLI

| Topik | Alternatif |
|---|---|
| ACME | `certbot` ke environment staging Let's Encrypt, atau server uji Pebble |
| CAA | `dig CAA example.com` |
| Pencarian log CT | [crt.sh](https://crt.sh) |
| SSH certificate | `ssh-keygen -s` |

## 10. Bersihkan

```bash
cd /tmp
rm -r /tmp/crypto-lab-2
```
