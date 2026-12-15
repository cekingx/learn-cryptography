# Cryptography: dari Hashing sampai Post-Quantum

Setiap kali kita membuka situs HTTPS, mengirim transaksi Ethereum, atau login dengan passkey, kriptografi menjawab beberapa pertanyaan di balik layar:

1. Apakah data ini masih utuh?
2. Apakah data ini benar dari pengirim yang diklaim?
3. Bagaimana agar hanya penerima yang bisa membacanya?
4. Bagaimana dua pihak yang belum pernah bertemu bisa punya kunci rahasia bersama?

Artikel ini membahas alat untuk menjawab tiap pertanyaan itu, dimulai dari yang paling sederhana, lalu melihat bagaimana semuanya dirangkai, dan diakhiri dengan ancaman yang sedang disiapkan dunia kriptografi: komputer kuantum.

## 1. Peta besar: tujuan dan kunci

Kriptografi sering dibagi menjadi tiga jenis: **hashing**, **encryption**, dan **signature**. Pembagian ini berguna sebagai pegangan awal, tetapi menyederhanakan. Gambaran yang lebih lengkap muncul jika kita memakai dua sumbu sekaligus.

**Sumbu pertama adalah tujuan:** apa yang ingin dibuktikan atau dilindungi.

**Sumbu kedua adalah cara kunci dipakai:**

- **Symmetric:** satu kunci rahasia yang sama dipegang kedua pihak.
- **Asymmetric:** sepasang kunci, yaitu public key (boleh disebar) dan private key (dirahasiakan).

Symmetric dan asymmetric bukan jenis kriptografi tambahan. Keduanya menjelaskan *bagaimana* sebuah tujuan dicapai. Jika kedua sumbu digabung, petanya menjadi seperti ini:

| Tujuan | Symmetric | Asymmetric |
|---|---|---|
| Keutuhan data (**hashing**) | – (tanpa kunci) | – |
| Autentikasi pesan | **MAC** (HMAC, CMAC, Poly1305) | **Signature** (Ed25519, ECDSA) |
| Menyepakati kunci | – | **Key exchange** (X25519, ML-KEM) |
| Kerahasiaan (**encryption**) | AES-GCM, ChaCha20-Poly1305 | RSA-OAEP, HPKE |

Singkatnya, tujuan menjawab "untuk apa?", sedangkan symmetric/asymmetric menjawab "kuncinya bagaimana?". Bagian-bagian berikut menelusuri tabel ini dari atas ke bawah.

## 2. Hashing: sidik jari data

Fungsi hash mengubah data sebesar apa pun menjadi keluaran berukuran tetap, mis. 32 byte untuk SHA-256. Sifat pentingnya:

- **Satu arah:** dari hash, data aslinya tidak bisa dihitung balik.
- **Sensitif:** perubahan satu bit pada input menghasilkan hash yang sama sekali berbeda.
- **Tahan tabrakan:** praktis mustahil menemukan dua input dengan hash yang sama.

Contohnya SHA-256 (Bitcoin, sertifikat TLS) dan Keccak-256 (Ethereum).

### 2.1 Hash yang sengaja lambat: menyimpan password

Ada satu kasus ketika hash yang cepat justru berbahaya: **menyimpan password**. Jika database bocor dan isinya `SHA256(password)`, penyerang dengan GPU bisa mencoba miliaran tebakan per detik. Password buatan manusia mudah ditebak, sehingga sebagian besar akan cepat terbongkar.

Karena itu password disimpan dengan **password hashing**, yang punya dua ciri tambahan:

- **Salt:** nilai acak unik per user yang ikut di-hash dan disimpan di samping hasilnya. Dengan salt, dua user dengan password sama punya hash berbeda, dan tabel hash siap pakai (*rainbow table*) jadi tidak berguna.
- **Sengaja mahal:** tiap percobaan butuh waktu (dan pada algoritma modern, juga memori) yang bisa diatur. Bagi server, satu login yang butuh sekitar 100 ms tidak terasa, tetapi bagi penyerang yang mencoba miliaran tebakan, biayanya menjadi sangat besar.

Tiga algoritma yang paling umum:

| | PBKDF2 | bcrypt | Argon2 |
|---|---|---|---|
| Tahun | 2000 (RFC 8018) | 1999 | 2015, pemenang Password Hashing Competition (RFC 9106) |
| Cara kerja | mengulang HMAC (mis. HMAC-SHA256) ribuan sampai ratusan ribu kali | berbasis cipher Blowfish dengan *key setup* yang mahal | **memory-hard**: setiap percobaan harus mengisi dan membaca banyak memori |
| Parameter | jumlah iterasi | cost factor (2^cost putaran) | memori, iterasi, paralelisme |
| Tahan GPU/ASIC | lemah, hanya butuh CPU | sedang, butuh sedikit memori (≈4 KB) | kuat, memori besar membuat GPU/ASIC mahal |
| Catatan | dipilih jika butuh kepatuhan FIPS | input maksimal 72 byte, sisanya diabaikan | pakai varian **Argon2id** |
| Rekomendasi OWASP | PBKDF2-HMAC-SHA256, 600.000 iterasi | cost ≥ 10 | Argon2id, memori 19 MiB, 2 iterasi, paralelisme 1 |

Urutan pilihan untuk sistem baru: **Argon2id**, lalu scrypt (juga memory-hard), lalu bcrypt, lalu PBKDF2 bila ada tuntutan FIPS.

Algoritma yang sama juga dipakai sebagai **KDF berbasis password**, yaitu mengubah password menjadi kunci enkripsi. Contoh di dunia blockchain:

- **BIP-39:** mnemonic (12/24 kata) diubah menjadi seed wallet dengan PBKDF2-HMAC-SHA512, 2048 iterasi.
- **Keystore Ethereum** (file JSON wallet): kunci untuk mengenkripsi private key diturunkan dari password dengan scrypt atau PBKDF2.

Jangan tertukar dengan **HKDF**. HKDF juga KDF, tetapi untuk input yang sudah acak dan kuat (mis. shared secret dari key exchange, lihat bagian 5), sehingga dibuat cepat. PBKDF2, bcrypt, dan Argon2 untuk input lemah seperti password, sehingga dibuat lambat.

Jebakan yang sering terjadi:

- Memakai MD5, SHA-1, atau SHA-256 polos untuk password, meski sudah diberi salt.
- Membuat format sendiri. Pakai fungsi `hash`/`verify` dari library; hasilnya berupa string yang sudah memuat algoritma, parameter, dan salt (mis. `$argon2id$v=19$m=19456,t=2,p=1$...` atau `$2b$12$...`), dan verifikasinya sudah constant-time.
- Parameter tidak pernah dinaikkan. Saat user login dan hash-nya masih memakai parameter lama, hitung ulang dengan parameter baru.

### 2.2 Batas hashing

Baik hash biasa maupun hash password **tidak memakai kunci** (salt bukan rahasia). Itu kekuatannya sekaligus kelemahannya. Hash bisa membuktikan data tidak berubah, *asalkan* nilai hash-nya sendiri kita dapat dari sumber tepercaya. Jika penyerang bisa mengubah pesan, ia juga bisa menghitung ulang hash-nya. Untuk membuktikan pesan benar-benar dari pihak tertentu, kita butuh unsur yang hanya dimiliki pengirim: **kunci**. Di situlah MAC masuk.

## 3. MAC: autentikasi dengan kunci bersama

**MAC (Message Authentication Code)** adalah "label" pendek yang dihitung dari **pesan + kunci rahasia bersama**. MAC membuktikan dua hal:

- **Integritas:** pesan tidak diubah.
- **Keaslian:** pesan dibuat oleh pemegang kunci.

Bentuk yang paling umum adalah **HMAC (Hash-based MAC)**, misalnya HMAC-SHA256. Cara kerjanya:

1. Pengirim menghitung `tag = HMAC(kunci, pesan)`, lalu mengirim pesan beserta tag.
2. Penerima menghitung ulang dengan kunci yang sama, lalu membandingkan hasilnya. Jika cocok, pesan asli dan utuh.

Kenapa tidak cukup memakai hash biasa?

- `SHA256(pesan)`: siapa pun bisa mengubah pesan lalu menghitung hash baru, seperti dibahas di bagian sebelumnya.
- `SHA256(kunci + pesan)`: SHA-256 rentan terhadap *length extension attack*, yaitu penyerang bisa menambah data di ujung pesan dan menghasilkan tag yang valid tanpa tahu kuncinya. HMAC menghindarinya dengan dua lapis hash memakai kunci yang diolah (`ipad`/`opad`).

Meski HMAC dibangun dari hash, **MAC bukan bagian dari hashing**. Hash hanya bahan bakunya, dan ada MAC yang tidak memakai hash sama sekali, mis. CMAC (dari AES) dan Poly1305. Dari sisi tujuan, MAC satu kelompok dengan signature: keduanya untuk autentikasi pesan.

**Contoh pakai:** JWT `HS256`, signature webhook (GitHub, Stripe), cookie session, API signing (AWS SigV4).

**Jebakan:** bandingkan tag dengan fungsi *constant-time*, mis. `hmac.compare_digest` di Python atau `crypto.timingSafeEqual` di Node. Jangan pakai `==`, karena perbandingan biasa bisa membocorkan isi tag lewat *timing attack*.

MAC cepat dan sederhana, tetapi punya dua keterbatasan yang lahir dari kunci bersamanya:

1. Kedua pihak harus **sudah berbagi kunci** sebelum berkomunikasi.
2. Karena kedua pihak bisa membuat tag, MAC **tidak bisa membuktikan kepada pihak ketiga** siapa pembuat pesannya.

Untuk mengatasi keduanya, kita beralih ke kriptografi asymmetric, dimulai dari signature.

## 4. Signature dan kriptografi kurva eliptik

Signature memecahkan keterbatasan MAC dengan memisahkan kunci: pesan **ditandatangani dengan private key** pengirim dan **diverifikasi dengan public key** pengirim. Siapa pun bisa memverifikasi, tetapi hanya pemilik private key yang bisa membuat signature. Inilah yang membuat signature bisa dijadikan bukti di depan pihak ketiga.

| | MAC (HMAC) | Signature (Ed25519) |
|---|---|---|
| Kunci | symmetric, satu kunci bersama | asymmetric, private/public |
| Siapa bisa verifikasi | hanya pemegang kunci | siapa saja dengan public key |
| Bukti pembuat ke pihak ketiga | tidak bisa | bisa |
| Kecepatan | sangat cepat | lebih lambat |

### 4.1 Fondasinya: kurva eliptik

Kebanyakan signature modern dibangun di atas **kurva eliptik**. Cara kerjanya:

- Private key adalah angka acak 256-bit, `d`.
- Public key adalah titik `Q = d × G`, dengan `G` titik awal standar pada kurva.
- Menghitung `Q` dari `d` mudah, tetapi mencari `d` dari `Q` praktis mustahil bagi komputer biasa.

Perlu dibedakan antara **kurva** dan **algoritma**. Kurva adalah "lapangan" matematikanya, sedangkan algoritma adalah aturan main yang berjalan di atasnya. Dua keluarga yang paling sering kita temui:

| Keluarga | Kurva | Algoritma di atasnya |
|---|---|---|
| 25519 | Curve25519 / edwards25519 | **Ed25519** (signature), **X25519** (key exchange) |
| SEC | secp256k1, secp256r1 (P-256) | **ECDSA** (signature), ECDH (key exchange) |

Angka "25519" berasal dari bilangan prima 2²⁵⁵ − 19. Curve25519 dan edwards25519 sebenarnya kurva yang sama dalam dua bentuk penulisan (Montgomery dan twisted Edwards).

> `ec25519` **bukan** nama algoritma standar. Biasanya itu sebutan informal, nama library, atau salah ketik dari `Ed25519`. Cek fungsi yang dipanggil: `sign`/`verify` berarti Ed25519, `ECDH`/shared secret berarti X25519.

### 4.2 Ed25519

Ed25519 adalah algoritma signature di atas edwards25519. Public key dan private key-nya 32 byte, dan signature-nya 64 byte. Ia dirancang agar cepat dan sulit dipakai secara salah, sehingga banyak dipakai di SSH key dan JWT (`EdDSA`).

### 4.3 ECDSA dan secp256k1

**ECDSA (Elliptic Curve Digital Signature Algorithm)** punya fungsi yang sama dengan Ed25519, tetapi rumusnya berbeda dan bisa berjalan di berbagai kurva. Bitcoin dan Ethereum menjalankannya di kurva **secp256k1**, dengan persamaan `y² = x³ + 7` (modulo bilangan prima besar). Namanya bisa dibaca per bagian:

| Bagian nama | Arti |
|---|---|
| `sec` | Standards for Efficient Cryptography |
| `p` | dihitung modulo bilangan **prima** |
| `256` | ukuran 256-bit |
| `k` | **Koblitz**, parameternya khusus sehingga komputasi bisa dipercepat |
| `1` | varian nomor 1 |

Di Ethereum, ECDSA muncul di dua tempat:

- **Transaksi:** ditandatangani private key wallet. Address diambil dari 20 byte terakhir `keccak256(public key)`, sehingga hashing dan signature bekerja berdampingan.
- **Smart contract:** fungsi bawaan `ecrecover` mengembalikan address penanda tangan dari hash dan signature (`v`, `r`, `s`).

```solidity
address signer = ecrecover(hash, v, r, s);
require(signer != address(0) && signer == owner, "invalid signature");
```

Pola ini dipakai untuk `permit` (ERC-20 gasless approval), meta-transaction, dan allowlist mint. Beberapa jebakan yang sering terjadi:

- `ecrecover` mengembalikan `address(0)` bila gagal, bukan revert.
- **Replay:** signature lama bisa dipakai ulang. Sertakan nonce, `chainId`, dan alamat contract (standarnya EIP-712).
- **Malleability:** satu pesan punya dua signature valid. Gunakan library `ECDSA` dari OpenZeppelin yang sudah menolaknya.
- Nilai acak `k` saat menandatangani, bila terulang, membocorkan private key.

### 4.4 secp256k1 vs secp256r1

ECDSA tidak terikat pada secp256k1. Di luar dunia blockchain, kurva yang jauh lebih umum adalah **secp256r1**, yang juga dikenal sebagai P-256. Keduanya sama-sama 256-bit, tetapi parameter dan pemakaiannya berbeda:

| | secp256k1 | secp256r1 |
|---|---|---|
| Nama lain | – | **P-256**, `prime256v1` (NIST) |
| Arti huruf | `k` = **Koblitz** | `r` = **random** |
| Persamaan | `y² = x³ + 7` | `y² = x³ − 3x + b` (`b` konstanta besar) |
| Asal parameter | sederhana dan jelas | diturunkan dari seed acak yang asal-usulnya tidak dijelaskan |
| Kecepatan | bisa dipercepat dengan trik endomorfisme (GLV) | dukungan hardware lebih luas |
| Dipakai di | Bitcoin, Ethereum, JWT `ES256K` | TLS, passkey/WebAuthn, Secure Enclave (Apple), TPM, HSM, smart card, JWT `ES256` |
| Keamanan | ≈128-bit | ≈128-bit |

Beberapa konsekuensinya:

- **Soal kepercayaan:** karena seed P-256 tidak dijelaskan, ada yang curiga NIST bisa menyisipkan kelemahan, apalagi setelah kasus Dual_EC_DRBG. Sampai sekarang belum ditemukan kelemahan pada P-256.
- **Kunci tidak bisa dipertukarkan.** Private key yang sama menghasilkan public key berbeda di masing-masing kurva, dan signature dari satu kurva tidak bisa diverifikasi di kurva lain.
- **Di Ethereum:** `ecrecover` hanya mendukung secp256k1. Untuk wallet berbasis passkey (P-256) ada precompile `P256VERIFY` (RIP-7212 di banyak L2, lalu EIP-7951 di mainnet lewat upgrade Fusaka). Cek ketersediaannya di chain target, karena dukungannya berbeda antar-chain.

### 4.5 Kenapa blockchain memilih secp256k1?

Ada anggapan bahwa secp256k1 dipilih karena komputasinya ringan sehingga block time bisa lebih cepat. Anggapan ini **tidak tepat**, karena block time ditentukan oleh desain konsensus, bukan oleh kecepatan verifikasi signature:

- **Bitcoin:** target sekitar 10 menit, dijaga oleh *difficulty adjustment* proof-of-work. Jika komputer makin cepat, difficulty naik dan block time tetap sekitar 10 menit.
- **Ethereum (PoS):** slot tetap 12 detik, ditentukan protokol.

Kecepatan signature tetap penting, tetapi pengaruhnya ada di sisi node: waktu memvalidasi transaksi dan blok, waktu *initial sync* yang harus memverifikasi ratusan juta signature historis, dan batas praktis jumlah transaksi per blok tanpa memberatkan node.

Alasan Satoshi memilih secp256k1 tidak pernah dijelaskan secara resmi. Dugaan yang umum:

1. **Parameter transparan.** `a = 0, b = 7` tidak menyisakan ruang untuk backdoor, berbeda dari seed P-256 yang tidak dijelaskan.
2. **Potensi efisiensi.** Struktur Koblitz memungkinkan optimasi GLV. Namun pada 2009, OpenSSL yang dipakai Bitcoin belum memanfaatkannya; percepatan nyata baru datang dari library `libsecp256k1` bertahun-tahun kemudian. Jadi efisiensi kemungkinan bukan alasan utama saat itu.
3. **Tersedia di OpenSSL**, sehingga mudah dipakai.

Ethereum kemudian memilihnya terutama demi **kompatibilitas** dengan ekosistem Bitcoin: library, hardware wallet, dan tooling yang sudah matang.

## 5. Key exchange: menyepakati kunci lewat jalur terbuka

Signature menyelesaikan masalah pembuktian identitas, tetapi masih ada satu masalah tersisa dari bagian 3: bagaimana dua pihak bisa punya **kunci rahasia bersama** tanpa pernah bertemu? Kunci ini dibutuhkan karena enkripsi data dalam jumlah besar jauh lebih efisien dengan kriptografi symmetric.

Jawabannya adalah **key exchange**. Dengan **X25519**, masing-masing pihak mengirim public key-nya, lalu menghitung `X25519(private saya, public dia)`. Keduanya mendapatkan *shared secret* yang sama, sementara penyadap yang hanya melihat kedua public key tidak bisa menghitungnya.

X25519 dan Ed25519 sering tertukar karena berasal dari kurva yang sama dan ukuran kuncinya sama-sama 32 byte. Padahal tugasnya berbeda:

| | Ed25519 | X25519 |
|---|---|---|
| Fungsi | signature | key exchange (ECDH) |
| Menjawab | "benarkah ini dari dia, dan tidak diubah?" | "bagaimana kita punya rahasia bersama lewat jalur terbuka?" |
| Operasi | `sign(private, pesan)`, `verify(public, pesan, signature)` | `X25519(private saya, public dia)` → shared secret |
| Output | signature 64 byte | shared secret 32 byte |
| Bentuk kurva | twisted Edwards (edwards25519) | Montgomery (curve25519) |
| Contoh pakai | SSH key, JWT (`EdDSA`) | TLS 1.3, WireGuard, Signal |

Hal penting saat memakai key exchange:

- X25519 sendiri **tidak membuktikan identitas**. Penyerang di tengah (MITM) bisa menyodorkan public key miliknya. Karena itu key exchange hampir selalu dipasangkan dengan signature.
- Shared secret jangan langsung dipakai sebagai kunci enkripsi. Olah dulu dengan KDF, mis. HKDF (bukan PBKDF2/Argon2, yang khusus untuk password; lihat bagian 2.1).
- Kunci Ed25519 bisa dikonversi ke X25519, tetapi sebaiknya buat pasangan kunci terpisah untuk tiap fungsi.

## 6. Encryption: menjaga kerahasiaan

Setelah kedua pihak punya kunci bersama, data bisa dienkripsi.

- **Symmetric encryption** seperti AES-GCM dan ChaCha20-Poly1305 memakai kunci yang sama untuk enkripsi dan dekripsi. Keduanya termasuk **AEAD** (Authenticated Encryption with Associated Data): enkripsi dan MAC digabung dalam satu langkah, sehingga data sekaligus rahasia, utuh, dan asli. Poly1305 pada ChaCha20-Poly1305 adalah MAC yang dibahas di bagian 3.
- **Asymmetric encryption** seperti RSA-OAEP dan HPKE mengenkripsi dengan **public** key penerima, dan hanya **private** key penerima yang bisa mendekripsi. Karena lambat, cara ini biasanya dipakai untuk membungkus kunci atau pesan kecil, bukan data besar.

## 7. Semua dirangkai: HTTPS (TLS 1.3)

Sekarang semua bagian bisa dilihat bekerja bersama. Saat browser membuka situs HTTPS:

1. **Key exchange** (X25519, atau hybrid dengan ML-KEM) menghasilkan kunci bersama antara browser dan server.
2. **Signature** dari server (Ed25519, ECDSA P-256, atau RSA) atas jalannya handshake membuktikan bahwa browser benar-benar berbicara dengan server asli, bukan penyerang di tengah.
3. **Symmetric encryption** berbentuk AEAD (AES-GCM atau ChaCha20-Poly1305) melindungi seluruh data dengan kunci tadi, karena jauh lebih cepat.
4. **Hashing** bekerja di sepanjang proses: meringkas transkrip handshake dan menurunkan kunci lewat HKDF.

Keempat pertanyaan di awal artikel terjawab sekaligus dalam satu koneksi.

## 8. Ancaman ke depan: post-quantum cryptography

Semua kriptografi asymmetric di atas (RSA, ECDSA, Ed25519, X25519) bersandar pada soal matematika yang sulit bagi komputer biasa. Komputer kuantum yang cukup besar, dengan **algoritma Shor**, bisa memecahkan soal-soal itu. Mesin sebesar itu belum ada, tetapi persiapannya sudah berjalan.

**Post-quantum cryptography (PQC)** adalah kriptografi yang dirancang tetap aman terhadap serangan komputer kuantum. Ia berjalan di komputer biasa; yang "kuantum" adalah penyerangnya.

Dampaknya tidak sama untuk tiap bagian peta di bagian 1:

| Yang terdampak | Dampak | Pengganti / tindakan |
|---|---|---|
| Key exchange, public-key encryption | jebol (Shor) | **ML-KEM** (FIPS 203) |
| Signature | jebol (Shor) | **ML-DSA** (FIPS 204), **SLH-DSA** (FIPS 205) |
| Symmetric encryption, MAC | hanya melemah (Grover) | pakai kunci 256-bit |
| Hashing | hanya melemah | pakai SHA-256 ke atas |

- **Kenapa mendesak:** strategi *harvest now, decrypt later*, yaitu merekam data terenkripsi hari ini lalu membukanya nanti. Karena itu key exchange diganti lebih dulu.
- **Praktiknya hybrid:** `X25519MLKEM768` menggabungkan X25519 dan ML-KEM, sehingga tetap aman selama salah satunya belum jebol. Sudah dipakai di TLS oleh browser dan layanan besar seperti Cloudflare.
- **Kekurangan:** ukuran kunci dan signature jauh lebih besar. Signature Ed25519 hanya 64 byte, sedangkan ML-DSA-44 sekitar 2,4 KB.

## 9. Ringkasan

| Algoritma | Tujuan | Kunci | Tahan kuantum? |
|---|---|---|---|
| SHA-256, Keccak-256 | hashing | tanpa kunci | cukup (melemah) |
| Argon2id, scrypt, bcrypt, PBKDF2 | hashing password / KDF dari password | tanpa kunci (pakai salt) | cukup |
| HKDF | KDF dari secret yang kuat | tanpa kunci | cukup |
| HMAC, Poly1305 | autentikasi (MAC) | symmetric | cukup |
| Ed25519, ECDSA (secp256k1, P-256) | autentikasi (signature) | asymmetric | tidak |
| ML-DSA, SLH-DSA | autentikasi (signature) | asymmetric | ya |
| X25519 | key exchange | asymmetric | tidak |
| ML-KEM | key exchange (KEM) | asymmetric | ya |
| AES-256-GCM, ChaCha20-Poly1305 | encryption (AEAD) | symmetric | cukup (kunci 256-bit) |
| RSA-OAEP | encryption | asymmetric | tidak |
