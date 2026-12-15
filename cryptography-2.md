# Cryptography 2: PKI dan Certificate

Artikel pertama membahas **signature**: pesan di-sign dengan private key, lalu siapa pun bisa memverifikasinya dengan public key. Signature membuktikan bahwa pengirim memegang private key tertentu. Tetapi pertanyaannya bergeser: **public key siapa ini?** Penyerang bisa menyodorkan public key miliknya sendiri sambil mengaku sebagai orang lain, dan signature-nya tetap valid.

Kriptografi saja tidak bisa menjawab "public key ini milik `bank.co.id`". Dibutuhkan sistem yang **mengikat public key ke sebuah identitas**. Sistem itu disebut **PKI (Public Key Infrastructure)**, dan wujud ikatannya adalah **certificate**.

Intinya sederhana: **certificate hanyalah sebuah record yang di-sign.** Record itu berisi identitas, public key, dan validity period; signature dari CA, ditambah chain of trust dan aturan validasi, membuat record itu bisa dipercaya (bagian 2.2). Certificate tidak mengenkripsi apa pun dan tidak menyepakati key apa pun. Cara certificate dipakai di TLS bersama key exchange seperti X25519 dibahas terpisah di artikel ketiga (`cryptography-3.md`).

## 1. Masalah: mengikat public key ke identitas

Ada beberapa cara mengikat public key ke identitas, masing-masing dengan kompromi sendiri:

| Cara | Ide | Contoh | Kelemahan |
|---|---|---|---|
| **TOFU** (*Trust On First Use*) | percayai key yang dilihat pertama kali, curigai jika berubah | SSH `known_hosts` | koneksi pertama tetap bisa disadap |
| **Pre-shared / pinning** | key sudah ditanam sebelumnya | aplikasi mobile, WireGuard | sulit diganti, tidak skala |
| **Web of trust** | pengguna saling menandatangani key | PGP | rumit, jarang dipakai orang awam |
| **CA (Certificate Authority)** | trusted third party menandatangani ikatan key–identitas | HTTPS, code signing | harus memercayai CA |
| **Identitas dari key itu sendiri** | identitas *adalah* turunan public key | address Ethereum/Bitcoin | identitas berupa angka acak, bukan nama |

Web memilih model **CA**. Browser membawa daftar trusted CA, dan CA itulah yang menjamin bahwa public key tertentu milik domain tertentu.

## 2. Certificate X.509: isi dan formatnya

Certificate pada dasarnya adalah pernyataan yang **ditandatangani CA**:

> "Public key `Q` ini milik `example.com`, berlaku dari tanggal A sampai B." — tertanda, CA X

Format standarnya **X.509 v3** (RFC 5280). Field-field penting:

| Field | Isi |
|---|---|
| `Version` | hampir selalu v3 |
| `Serial Number` | nomor unik dari CA, dipakai saat revocation |
| `Issuer` | nama CA yang menandatangani |
| `Subject` | pemilik certificate (mis. `CN=example.com`) |
| `Validity` | `notBefore` dan `notAfter` |
| `Subject Public Key Info` | algoritma dan public key pemilik (mis. ECDSA P-256) |
| `Extensions` | lihat tabel berikut |
| `Signature Algorithm` + `Signature` | signature CA atas seluruh isi di atas |

Extension yang paling sering ditemui:

| Extension | Fungsi |
|---|---|
| **Subject Alternative Name (SAN)** | daftar nama yang dicakup: `DNS:example.com`, `DNS:*.example.com`, IP |
| **Basic Constraints** | `CA:TRUE` (boleh menandatangani certificate lain) atau `CA:FALSE`; `pathLen` membatasi kedalaman chain |
| **Key Usage** | operasi yang diizinkan: `digitalSignature`, `keyCertSign`, `cRLSign`, … |
| **Extended Key Usage (EKU)** | tujuan: `serverAuth`, `clientAuth`, `codeSigning`, … |
| **Authority / Subject Key Identifier** | penanda key untuk menyusun chain |
| **CRL Distribution Points**, **Authority Information Access** | lokasi daftar revocation dan certificate issuer |
| **SCT List** | bukti certificate sudah dicatat di log Certificate Transparency (bagian 7) |

Catatan:

- **Hostname dicek di SAN, bukan di `CN`.** Browser sudah lama mengabaikan `CN` untuk pencocokan nama. Certificate tanpa SAN akan ditolak.
- **Wildcard** `*.example.com` hanya mencakup satu label: cocok untuk `api.example.com`, tidak untuk `example.com` maupun `a.b.example.com`.

**Encoding.** Isi certificate ditulis dalam struktur **ASN.1**, diserialisasi dengan **DER** (biner). Versi teksnya **PEM**, yaitu DER yang di-base64 dan dibungkus penanda:

```
-----BEGIN CERTIFICATE-----
MIIDzTCCA1OgAwIBAgISA...
-----END CERTIFICATE-----
```

Ekstensi file (`.pem`, `.crt`, `.cer`, `.der`) tidak konsisten antar-tool. Yang menentukan adalah isinya: teks berawalan `-----BEGIN` berarti PEM, selain itu biasanya DER.

### 2.1 Dua algoritma dalam satu certificate

Setiap certificate memuat dua algoritma milik dua pihak yang berbeda:

| | Subject Public Key Algorithm | Certificate Signature Algorithm |
|---|---|---|
| Milik siapa | **pemilik** certificate (subject), mis. `example.com` | **issuer**, yaitu CA yang menandatangani |
| Menjelaskan | public key yang disimpan *di dalam* certificate ini | cara certificate ini di-sign |
| Dipakai saat | pemilik membuktikan ia memegang private key-nya (mis. di handshake TLS) | verifier memeriksa signature dengan public key issuer |
| Membuktikan | "pemegang certificate memegang private key ini" | "trusted CA menjamin record ini" |
| Contoh | `EC Public Key`, kurva P-256 | `ecdsa-with-SHA384` |
| Ada hash? | tidak, hanya jenis key (dan kurva) | ya, algoritma signature + hash |

Analoginya paspor: foto dan sidik jari di dalamnya milik kita (subject public key), sedangkan stempel di paspor milik pemerintah (signature issuer), dan kita tidak bisa membuat stempel itu sendiri.

Keduanya bisa berbeda: certificate dengan key ECDSA bisa saja di-sign oleh CA ber-key RSA. Sebutan "certificate ECDSA" mengacu ke subject public key-nya, bukan ke signature CA. Dalam sebuah chain, **Signature Algorithm sebuah certificate selalu cocok dengan Subject Public Key certificate satu tingkat di atasnya**:

```
Root          Subject key: RSA 4096      Signature: self-signed
Intermediate  Subject key: ECDSA P-384   Signature: sha256WithRSAEncryption  ← di-sign key RSA milik Root
Leaf          Subject key: ECDSA P-256   Signature: ecdsa-with-SHA384         ← di-sign key P-384 milik Intermediate
```

**Algoritma subject key.** Untuk certificate web publik, pilihannya **ECDSA P-256** (lebih kecil dan cepat) atau **RSA 2048/3072**. Ed25519 belum diterima di Web PKI publik. Inilah tempat P-256 dari artikel pertama (bagian 4.4) paling banyak dipakai.

**Algoritma signature** yang diizinkan CA/Browser Forum untuk certificate web:

| Algoritma | Nama di certificate | Catatan |
|---|---|---|
| RSA PKCS#1 v1.5 + SHA-256/384/512 | `sha256WithRSAEncryption` | paling umum |
| ECDSA P-256 + SHA-256 | `ecdsa-with-SHA256` | |
| ECDSA P-384 + SHA-384 | `ecdsa-with-SHA384` | umum untuk intermediate ECDSA |
| RSASSA-PSS | `rsassaPss` | diizinkan, jarang dipakai |

Hash-nya penting karena CA sebenarnya menandatangani hash dari record. Jika hash bisa ditabrakkan, penyerang bisa meminta CA menandatangani satu certificate lalu memakai signature itu untuk certificate lain. Karena itu **MD5** ditinggalkan (rogue CA certificate pada 2008, malware Flame pada 2012) dan **SHA-1** ditolak browser sejak 2017, tahun yang sama dengan SHAttered, tabrakan SHA-1 publik pertama. Sekarang minimal SHA-256.

### 2.2 Lebih dari sekadar "record yang di-sign"

Gambaran "certificate = record + signature" sudah benar, tetapi ada tiga hal yang membuatnya lebih tepat.

**1. Signature saja tidak cukup.** Siapa pun bisa membuat record lalu menandatanganinya sendiri; itulah *self-signed certificate*. Certificate baru bisa dipercaya jika verifier:

- menelusuri chain sampai root yang ada di trust store-nya (bagian 3), dan
- memeriksa aturan-aturannya: validity period, nama di SAN, `CA:TRUE` pada issuer, EKU, revocation, dan CT (bagian 4).

Jadi kepercayaan datang dari "di-sign oleh pihak yang sudah saya percaya, sesuai aturan", bukan dari keberadaan signature itu sendiri.

**2. Record juga menyatakan apa yang boleh dilakukan key-nya.** Isinya bukan hanya "key ini milik `example.com`", tetapi juga "key ini boleh dipakai untuk `serverAuth`, dan tidak boleh menandatangani certificate lain" (`CA:FALSE`, Key Usage, EKU). Certificate lebih tepat dilihat sebagai **pernyataan izin**, bukan sekadar data.

**3. Certificate sendirian tidak membuktikan siapa lawan bicara kita.** Certificate itu publik: siapa pun bisa menyalin dan mengirim ulang. Certificate baru berguna jika protokol yang memakainya juga memaksa pihak lain **membuktikan ia memegang private key** yang cocok. Di TLS, bukti itu adalah `CertificateVerify` (artikel ketiga, bagian 3); di code signing, bukti itu adalah signature atas file aplikasinya. Jadi certificate memang terpisah dari key exchange dan encryption, tetapi tetap punya tugas di dalam protokol: **autentikasi**.

**Pengecualian historis.** Di TLS 1.2 dengan RSA key exchange, key milik certificate *juga* dipakai untuk key exchange: klien mengenkripsi secret sesi dengan public key di certificate. Mencampur dua tugas inilah yang menghilangkan forward secrecy (artikel ketiga, bagian 3.2). TLS 1.3 menghapus mode tersebut, sehingga pemisahan "certificate untuk identitas, key exchange untuk kerahasiaan" sekarang dijamin oleh protokolnya.

Dalam satu kalimat: **certificate adalah record yang di-sign CA, mengikat key ke identitas dan menyatakan apa yang boleh dilakukan key itu; protokol seperti TLS memakainya hanya untuk autentikasi, sementara kerahasiaan diurus key exchange dan AEAD.**

## 3. Chain of trust

CA tidak menandatangani certificate situs langsung dengan key utamanya. Strukturnya berlapis:

```
Root CA          (self-signed, ada di trust store)
  └─ Intermediate CA   (ditandatangani Root)
       └─ Leaf / end-entity   (example.com, ditandatangani Intermediate)
```

- **Root CA:** certificate-nya ditandatangani dirinya sendiri (*self-signed*). Ia dipercaya bukan karena signature-nya, tetapi karena **sudah tertanam di trust store**: Mozilla NSS, Apple, Microsoft, Chrome Root Store, Android, atau bundle `ca-certificates` di Linux. Karena itu root lama dengan self-signature SHA-1 pun tetap diterima.
- **Intermediate CA:** menandatangani certificate sehari-hari. Private key root disimpan **offline** di HSM dan jarang dipakai. Jika intermediate bocor, ia bisa di-revoke tanpa mengganti root yang tertanam di miliaran perangkat.
- **Leaf:** certificate milik situs atau layanan, `CA:FALSE`.

**Pemilik certificate wajib menyertakan leaf beserta semua intermediate-nya** (tanpa root). Kesalahan klasik di server web: intermediate lupa dipasang. Chrome di desktop sering tetap berhasil karena bisa mengambil intermediate lewat AIA atau dari cache, sementara `curl`, Android, atau library di backend gagal dengan error seperti `unable to get local issuer certificate`. Gejalanya: "di browser saya jalan, di server lain error".

## 4. Bagaimana verifier memvalidasi certificate

Saat menerima certificate chain, verifier (browser, `curl`, library HTTP, sistem operasi saat memeriksa code signing) memeriksa:

1. **Chain tersusun sampai trusted root**, dan setiap signature valid (signature intermediate atas leaf, signature root atas intermediate).
2. **Validity period:** waktu sekarang di antara `notBefore` dan `notAfter`. Jam perangkat yang salah menyebabkan error certificate.
3. **Nama cocok:** nama yang dituju (mis. hostname) ada di SAN.
4. **Batasan:** CA di tengah chain punya `CA:TRUE` dan `pathLen` tidak dilanggar; EKU leaf cocok dengan pemakaiannya (mis. `serverAuth` untuk server web).
5. **Revocation:** certificate tidak di-revoke (bagian 6). Penerapannya berbeda-beda antar-verifier.
6. **Certificate Transparency:** Chrome dan Safari mewajibkan bukti SCT (bagian 7).

Semua langkah ini hanya membuktikan satu hal: **record di dalam certificate bisa dipercaya**. Certificate itu publik dan siapa pun bisa menyalinnya. Membuktikan bahwa lawan bicara benar-benar memegang private key milik certificate adalah tugas protokol yang memakainya, mis. pesan `CertificateVerify` di TLS (artikel ketiga).

## 5. Mendapatkan certificate

Alurnya:

1. **Buat key pair** di server. Private key tidak pernah dikirim ke CA.
2. **Buat CSR** (*Certificate Signing Request*, format PKCS#10): berisi public key dan nama yang diminta, ditandatangani private key sebagai bukti kepemilikan key.
3. **CA memvalidasi** bahwa pemohon menguasai nama tersebut.
4. **CA menerbitkan** certificate yang ditandatanganinya.

### 5.1 Tingkat validasi

| Jenis | Yang divalidasi | Catatan |
|---|---|---|
| **DV** (Domain Validated) | penguasaan domain | otomatis, mayoritas certificate web |
| **OV** (Organization Validated) | domain + keberadaan organisasi | dicek manual |
| **EV** (Extended Validation) | pemeriksaan organisasi lebih ketat | browser sudah menghapus tampilan khusus EV sejak 2019 |

Secara kriptografi ketiganya sama kuat. Perbedaannya hanya pada seberapa jauh identitas pemohon diperiksa.

### 5.2 ACME dan Let's Encrypt

**ACME** (RFC 8555) adalah protokol untuk mengotomasi penerbitan certificate DV. Dipopulerkan oleh Let's Encrypt, sekarang didukung banyak CA. Client-nya antara lain `certbot`, `acme.sh`, `lego`, `cert-manager` (Kubernetes), dan Caddy yang menjalankannya bawaan. Bukti penguasaan domain dilakukan lewat *challenge*:

| Challenge | Cara | Cocok untuk |
|---|---|---|
| **HTTP-01** | taruh token di `http://domain/.well-known/acme-challenge/` | server web biasa, port 80 terbuka |
| **DNS-01** | taruh token di record TXT `_acme-challenge.domain` | **wildcard**, server internal tanpa akses publik |
| **TLS-ALPN-01** | jawab di port 443 dengan certificate khusus | hanya port 443 yang terbuka |

**CAA record** (RFC 8659) di DNS membatasi CA mana yang boleh menerbitkan certificate untuk domain kita, mis. `example.com. CAA 0 issue "letsencrypt.org"`. CA wajib memeriksanya sebelum menerbitkan.

## 6. Validity period dan revocation

Jika private key bocor, certificate-nya harus bisa **di-revoke** sebelum validity period-nya habis. Mekanismenya:

| Mekanisme | Cara kerja | Masalah |
|---|---|---|
| **CRL** (Certificate Revocation List) | CA menerbitkan daftar serial yang di-revoke | daftar bisa besar |
| **OCSP** | verifier bertanya ke CA "serial ini masih valid?" | lambat, dan CA jadi tahu situs apa yang dikunjungi (privasi) |
| **OCSP stapling** | server menyertakan jawaban OCSP yang di-sign CA saat koneksi | bergantung pada konfigurasi server |
| **CRLSets** (Chrome), **CRLite** (Firefox) | browser mendistribusikan ringkasan daftar revocation ke pengguna | tidak mencakup semua certificate (CRLSets) |

Dalam praktiknya, revocation di web tidak pernah benar-benar andal: banyak verifier memakai *soft-fail*, yaitu jika pengecekan gagal, koneksi tetap jalan, dan penyerang yang bisa melakukan MITM juga bisa memblokir pengecekan itu. Let's Encrypt bahkan menghentikan layanan OCSP pada 2025 dan beralih ke CRL.

Karena itu industri memilih jalan lain: **memperpendek validity period**. Certificate yang cepat expired membatasi kerusakan dari key yang bocor, tanpa bergantung pada revocation.

- Dulu certificate bisa berlaku beberapa tahun; sekarang maksimal 398 hari.
- CA/Browser Forum (ballot SC-081, 2025) menetapkan batas yang terus turun: **200 hari** mulai 15 Maret 2026, **100 hari** mulai 15 Maret 2027, dan **47 hari** mulai 15 Maret 2029.
- Let's Encrypt sudah lama memakai 90 hari, dan juga menawarkan certificate berumur pendek (sekitar 6 hari).

Konsekuensinya jelas: **perpanjangan certificate harus otomatis**. Memperpanjang secara manual dengan pengingat di kalender tidak akan bertahan.

## 7. Certificate Transparency: mengawasi CA

Model CA punya kelemahan bawaan: **CA mana pun di trust store bisa menerbitkan certificate untuk domain mana pun**. Satu CA yang dibobol cukup untuk menyerang seluruh web. Ini pernah terjadi:

- **DigiNotar (2011):** dibobol, lalu menerbitkan certificate palsu untuk `*.google.com` yang dipakai menyadap pengguna di Iran. DigiNotar dikeluarkan dari semua trust store dan bangkrut.
- **Symantec (2017–2018):** ditemukan berulang kali salah menerbitkan certificate, sehingga browser secara bertahap berhenti memercayai seluruh root-nya.

**Certificate Transparency** (CT, RFC 6962) mengatasinya dengan keterbukaan: setiap certificate harus dicatat di **log publik** yang hanya bisa ditambah (*append-only*). Log ini dibangun dengan **Merkle tree**, struktur hash yang sama dengan yang dipakai blockchain, sehingga isinya tidak bisa diubah atau dihapus diam-diam tanpa ketahuan.

1. CA mengirim certificate ke beberapa log CT.
2. Log mengembalikan **SCT** (*Signed Certificate Timestamp*), janji yang di-sign bahwa certificate akan dicatat.
3. SCT disisipkan ke certificate. Browser menolak certificate tanpa SCT yang cukup.
4. Pemilik domain bisa **memantau** log untuk melihat semua certificate yang pernah diterbitkan atas namanya, mis. lewat [crt.sh](https://crt.sh).

CT tidak mencegah CA salah menerbitkan certificate, tetapi memastikan setiap kesalahan **pasti ketahuan**. Efek sampingnya: nama subdomain yang ada di certificate menjadi publik. Jangan menaruh nama internal yang rahasia di certificate publik.

## 8. Pinning

**Pinning** berarti aplikasi hanya menerima key atau certificate tertentu, tidak sekadar "apa pun yang ditandatangani trusted CA".

- **HPKP** (pinning untuk browser lewat header HTTP) sudah dihapus dari browser sekitar 2018: terlalu mudah membuat situs sendiri tidak bisa diakses secara permanen jika salah konfigurasi.
- **Aplikasi mobile** masih sering memakai pinning. Praktik yang aman: pin **public key** (hash SPKI), bukan certificate leaf yang terus berganti; sertakan **pin cadangan**; dan siapkan mekanisme memperbarui pin tanpa harus merilis aplikasi baru. Dengan validity period certificate yang makin pendek, pinning ke leaf menjadi semakin berisiko.

## 9. Di mana certificate dipakai

Karena certificate hanyalah record yang di-sign, ia bisa dipakai di mana pun ada kebutuhan "public key ini milik siapa":

| Area | Bentuk |
|---|---|
| **TLS / HTTPS** | pemakai terbesar; server (dan pada mTLS, juga klien) mengirim certificate chain. Dibahas di artikel ketiga |
| **Code signing** | aplikasi Windows (Authenticode), macOS (Developer ID + notarization), driver |
| **Email** | S/MIME, certificate untuk alamat email |
| **SSH certificates** | CA OpenSSH menandatangani key user/host. Formatnya **bukan** X.509, tetapi idenya sama, dan menggantikan TOFU `known_hosts` |
| **Supply chain** | **Sigstore**: certificate berumur ~10 menit, diterbitkan berdasarkan login OIDC, dicatat di log transparansi (Rekor) |
| **Passkey / WebAuthn** | *attestation* opsional berupa certificate chain dari pembuat authenticator, untuk membuktikan model perangkatnya |
| **Dokumen dan electronic signature** | PDF yang di-sign, certificate elektronik yang diterbitkan penyelenggara sertifikasi elektronik (PSrE) |

Untuk layanan internal, organisasi biasanya menjalankan **CA privat** sendiri (mis. `step-ca`, HashiCorp Vault PKI, AWS Private CA). Root-nya hanya dipasang di sistem milik organisasi, bukan di trust store publik.

### 9.1 Kenapa blockchain tidak butuh CA?

Blockchain memakai pendekatan terakhir di tabel bagian 1: **identitas diturunkan langsung dari public key**. Address Ethereum adalah 20 byte terakhir `keccak256(public key)`, sehingga tidak ada yang perlu menjamin "public key ini milik address itu"; hubungannya bisa dihitung siapa pun. `ecrecover` di artikel pertama (bagian 4.3) bekerja tepat karena ini.

Harganya: identitas berupa deretan heksadesimal, bukan nama yang bisa dibaca manusia. Begitu manusia butuh nama, masalah PKI muncul kembali dalam bentuk lain:

- **ENS** (`vitalik.eth`) memetakan nama ke address. Kepercayaannya pindah ke smart contract ENS dan pemilik nama.
- **Phishing address** dan **address poisoning** pada dasarnya serangan terhadap ikatan "nama/identitas ↔ key", masalah yang sama yang coba diselesaikan certificate.

## 10. Jebakan yang sering terjadi

- **Intermediate tidak disertakan** (bagian 3). Gunakan file `fullchain.pem`, bukan `cert.pem` saja.
- **Certificate expired** karena perpanjangan manual. Otomatiskan, lalu pantau tanggal `notAfter`.
- **Private key bocor**: ikut ter-commit ke git, ada di image Docker, atau dibagikan antar-server tanpa perlu. Simpan dengan izin terbatas, idealnya di HSM/KMS untuk aset penting.
- **Wildcard terlalu luas**: satu key untuk `*.example.com` yang dipasang di banyak server berarti satu server dibobol, semua subdomain terdampak.
- **Self-signed di produksi**, yang membiasakan pengguna mengeklik "lanjutkan saja" pada peringatan browser.

## 11. Post-quantum dan PKI

Artikel pertama (bagian 8) menyebut signature ikut jebol oleh algoritma Shor. Karena certificate adalah record yang di-sign, seluruh PKI harus pindah ke signature post-quantum (ML-DSA, SLH-DSA):

- **Masalahnya ukuran.** Satu certificate chain memuat beberapa public key dan signature (leaf, intermediate, SCT). Dengan ML-DSA (signature ±2,4 KB, public key ±1,3 KB), ukuran chain bisa naik belasan KB.
- **Arah yang sedang diriset:** certificate chain yang lebih pendek, kompresi certificate, dan usulan seperti *Merkle Tree Certificates* yang mengurangi jumlah signature yang harus dikirim.
- **Root CA berumur panjang** (sering lebih dari 20 tahun), sehingga root post-quantum perlu disiapkan jauh sebelum komputer kuantum benar-benar ada.

Kenapa migrasi certificate boleh menyusul setelah key exchange dibahas di artikel ketiga.

## 12. Ringkasan

| Konsep | Menjawab |
|---|---|
| **Certificate X.509** | record "public key ini milik nama ini, sampai tanggal ini", ditandatangani CA |
| **Certificate sebagai pernyataan izin** | key milik siapa *dan* boleh dipakai untuk apa (`CA:FALSE`, Key Usage, EKU) |
| **Subject Public Key vs Signature Algorithm** | key milik pemilik certificate vs cara issuer menandatanganinya |
| **Root / Intermediate / Leaf** | chain of trust dari trust store sampai pemilik certificate |
| **SAN** | nama-nama yang dicakup certificate |
| **CSR** | permintaan certificate, membuktikan pemohon memegang private key |
| **ACME** (HTTP-01, DNS-01, TLS-ALPN-01) | otomasi bukti penguasaan domain |
| **CAA** | CA mana yang boleh menerbitkan untuk domain kita |
| **CRL / OCSP / stapling** | revocation certificate (dalam praktiknya lemah) |
| **Validity period pendek** | pengganti revocation yang lebih andal; menuju 47 hari |
| **Certificate Transparency** | setiap certificate tercatat publik, sehingga CA yang nakal ketahuan |
| **Pinning** | membatasi key yang diterima, di luar daftar CA |
| **Address blockchain** | identitas dari hash public key, tanpa CA |

Artikel pertama menjawab *bagaimana* membuktikan seseorang memegang sebuah key. PKI menjawab pertanyaan berikutnya: *key itu milik siapa*. Artikel ketiga menunjukkan bagaimana TLS memakai keduanya bersama key exchange.
