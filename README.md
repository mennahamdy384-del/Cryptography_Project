# CipherCore — Interactive Cryptography & Computer Security Lab

An interactive, client-side educational web application for **Computer Security and Cryptography**. Built with React and Vite, **CipherCore** demonstrates classical ciphers, modern symmetric block ciphers, asymmetric public-key encryption, and one-way cryptographic hashing—complete with step-by-step mathematical visualizations, input validation, and Dark/Light themes.

> **Privacy & Execution:** All cryptographic operations execute 100% locally in your browser. No plaintext, ciphertext, keys, or digests are ever transmitted to external services, and no user accounts or backend servers are required.

---

## Implemented Topics & Algorithms

### Classical Ciphers
1. **Caesar Cipher** (`src/crypto/caesar.js`)
   - $C = (p + k) \bmod 26$ and $p = (C - k) \bmod 26$ for integer shift $k \in [1, 25]$.
   - Preserves letter case, spaces, and punctuation; includes per-letter shift trace and 25-key brute-force table.
2. **Playfair Cipher** (`src/crypto/playfair.js`)
   - Generates the 5×5 key matrix (merging `I`/`J`, deduplicating keyword letters).
   - Preprocesses plaintext into digraphs (duplicate-pair `'X'`/`'Z'` splitting and odd-length padding).
   - Displays the 5×5 matrix and step-by-step Same Row, Same Column, and Rectangle transformations.
3. **Hill Cipher** (`src/crypto/hill.js`)
   - Supports $2 \times 2$ and $3 \times 3$ key matrices over $\mathbb{Z}_{26}$ using column vectors.
   - Validates $\gcd(\det(K) \bmod 26, 26) = 1$, computes $\det(K)^{-1}$ via the Extended Euclidean Algorithm, derives $K^{-1} \bmod 26$, and traces block-by-block matrix multiplication.

### Modern Symmetric Encryption
4. **DES — Data Encryption Standard** (`src/crypto/des.js`)
   - Full FIPS 46-3 implementation from scratch: 64-bit blocks, 56 effective key bits (`PC-1`, `PC-2`, shift schedule), `IP`, 16 Feistel rounds (`E`, 8 S-boxes $S_1\text{–}S_8$, `P`), 32-bit swap, and `IP⁻¹`.
   - Supports Hex block mode and UTF-8 Text mode (explicit PKCS#7 padding) with a 16-round Feistel inspector.
5. **AES — Advanced Encryption Standard** (`src/crypto/aes.js`)
   - Full FIPS-197 implementation from scratch: 128-bit blocks (4×4 column-major State) over $\text{GF}(2^8)$.
   - Supports **AES-128** (10 rounds), **AES-192** (12 rounds), and **AES-256** (14 rounds), omitting `MixColumns` in the final round.
   - Interactive round inspector displaying the 4×4 State after `SubBytes`, `ShiftRows`, `MixColumns`, and `AddRoundKey`.

### Asymmetric Encryption
6. **RSA — Rivest–Shamir–Adleman** (`src/crypto/rsa.js`)
   - Native JavaScript `BigInt` implementation of 6-step key generation ($n = p \times q$, $\varphi(n) = (p-1)(q-1)$, coprime $e$, Extended Euclidean $d$) and modular exponentiation ($C = M^e \bmod n$, $M = C^d \bmod n$).
   - Includes Numeric Mode ($0 \le M < n$) and Byte-by-Byte Text Mode ($n > 255$).

### One-Way Integrity
7. **Cryptographic Hashing** (`src/crypto/hashing.js`)
   - Uses the browser's native **Web Crypto API** (`crypto.subtle.digest`) supporting `SHA-256` (course standard), `SHA-384`, `SHA-512`, and legacy `SHA-1` (marked deprecated).
   - Strictly one-way (no fake decryption feature) with an interactive **Avalanche Effect** comparison tool.

---

## Technologies Used

- **React 18** + **Vite 5** (modular client-side SPA, zero external cryptography dependencies)
- **CSS Custom Properties** (`src/styles/themes.css`) for persistent Dark Mode (default) and Light Mode
- **Web Crypto API** (`crypto.subtle.digest`) for cryptographic hash digests
- **JavaScript `BigInt`** for exact RSA integer arithmetic
- **Vitest** for automated unit & test-vector verification

---

## Project Structure

```text
cryptography-lab/
├── index.html
├── package.json
├── vite.config.js
├── README.md
└── src/
    ├── App.jsx
    ├── main.jsx
    ├── styles/
    │   ├── themes.css
    │   └── global.css
    ├── utils/
    │   ├── modMath.js
    │   ├── encoding.js
    │   └── validators.js
    ├── crypto/
    │   ├── caesar.js
    │   ├── playfair.js
    │   ├── hill.js
    │   ├── des.js
    │   ├── aes.js
    │   ├── rsa.js
    │   └── hashing.js
    ├── data/
    │   └── educationalContent.js
    ├── components/
    │   ├── common/
    │   ├── home/
    │   ├── layout/
    │   └── workspaces/
    └── tests/
        ├── caesar.test.js
        ├── playfair.test.js
        ├── hill.test.js
        ├── des.test.js
        ├── aes.test.js
        ├── rsa.test.js
        └── hashing.test.js
```

---

## Running Locally on Windows 11

### Prerequisites
- **Node.js 20+** (includes `npm` and global `crypto.subtle` for Vitest)

### Installation & Commands
Open **PowerShell** or **Command Prompt** in the project folder:

```powershell
# 1. Install dependencies
npm install

# 2. Run the automated test suite
npm test

# 3. Start the local development server
npm run dev

# 4. Build for production
npm run build
```

Then open the local URL printed by Vite (typically `http://localhost:5173`) in your browser.

---

## Testing Checklist

Automated test suites in `src/tests/` verify:
- [x] **Caesar:** Lecture example (`K = 3`), mixed-case & punctuation preservation, 25-key brute force, invalid key/empty input rejection.
- [x] **Playfair:** `MONARCHY` 5×5 matrix construction, `ATTACK NOW` and `BALLOON` preprocessing, `IB SU PM NA` round-trip, `'XX'` fallback, odd-length ciphertext rejection.
- [x] **Hill:** `2×2` lecture matrix `[[9,4],[5,7]]` ($\det = 17$, $\det^{-1} = 23$, `ACT` $\to$ `IODW`), `3×3` invertible matrix round-trip, rejection of singular and non-coprime matrices.
- [x] **DES:** Stallings Table 4.2 & 4.3 test vectors, `PC-1` / `IP` / `K₁` verification, UTF-8 PKCS#7 round-trip, strict key/block length validation.
- [x] **AES:** Stallings Table 6.4 & 6.5 AES-128 test vectors, AES-192 (12 rounds) and AES-256 (14 rounds) round-trips, key/block validation.
- [x] **RSA:** Lecture Worked Examples 1 & 2, large `BigInt` primes, text mode round-trip, prime/coprimality/range validation.
- [x] **Hashing:** Exact `SHA-256` vectors for `"Hello Bob"` and `"Hello Bob!"`, empty string digest, `SHA-384`/`SHA-512`/`SHA-1`, avalanche bit-difference check.

---

## Screenshots

- `[Placeholder: Dashboard — Dark Mode]`
- `[Placeholder: Dashboard — Light Mode]`
- `[Placeholder: Playfair 5×5 Matrix & Digraph Trace]`
- `[Placeholder: AES 4×4 State Matrix Round Inspector]`
- `[Placeholder: RSA 6-Step Key Generation & Extended Euclid Trace]`
- `[Placeholder: Hashing Avalanche Comparison]`

---

## Academic-Use Limitations & Security Warnings

- **Classical Ciphers (Caesar, Playfair, Hill):** Completely broken by modern frequency analysis, brute-force, or Known-Plaintext Attacks (`K = C · P⁻¹ mod 26` for Hill). Included strictly for foundational study.
- **DES:** Obsolete due to its 56-bit effective key size. Never use DES for real-world sensitive data.
- **AES / DES Educational Modes:** Single/multi-block ECB execution is used to let students inspect raw block transformations directly. Production applications must use authenticated encryption modes such as **AES-GCM**.
- **RSA:** Simplified unpadded textbook RSA with small educational primes is insecure. Production RSA requires ≥ 2048-bit cryptographically generated primes and **RSA-OAEP** / **RSA-PSS** padding.
- **Hashing:** One-way digest generation only; a plain hash without a secret key (such as HMAC) does not prevent an active attacker from replacing both message and digest.
