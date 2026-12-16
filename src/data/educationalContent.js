/**
 * Academic explanations and lecture-grounded reference material for all seven topics.
 * Every formula, example, and limitation comes directly from the provided lecture slides.
 */

export const CATEGORIES = [
  {
    id: 'classical',
    title: 'Classical Ciphers',
    subtitle: 'Historical character and polygraphic substitution schemes over the English alphabet',
  },
  {
    id: 'symmetric',
    title: 'Symmetric Encryption',
    subtitle: 'Modern block ciphers sharing one secret key for both encryption and decryption',
  },
  {
    id: 'asymmetric',
    title: 'Asymmetric Encryption',
    subtitle: 'Public-key cryptography using mathematically related public and private key pairs',
  },
  {
    id: 'hashing',
    title: 'Hashing',
    subtitle: 'One-way cryptographic hash functions producing fixed-length message digests',
  },
];

export const ALGORITHMS = [
  {
    id: 'caesar',
    name: 'Caesar Cipher',
    category: 'classical',
    badge: 'Monoalphabetic Substitution',
    badgeTone: 'cyan',
    keySummary: 'Integer shift K (1–25)',
    paradigm: 'Symmetric (Single-Key)',
    shortDesc:
      'Shifts every English letter forward by a fixed key K modulo 26 while wrapping Z back to A.',
    education: {
      whatIs:
        'The Caesar Cipher is the simplest and earliest known substitution cipher, historically used by Julius Caesar. It replaces each letter of the alphabet with the letter standing K positions further down the alphabet.',
      howItWorks:
        'Each letter A–Z is mapped to an integer 0–25. Encryption adds the shift key K modulo 26: C = (p + K) mod 26. Decryption subtracts the same shift modulo 26: p = (C - K) mod 26. Spaces, punctuation, and letter case are preserved.',
      steps: [
        'Map each letter A–Z (or a–z) to its numerical position 0–25.',
        'Validate that the shift key K is an integer in the range 1 to 25.',
        'Encrypt with C = (p + K) mod 26, or decrypt with p = (C - K) mod 26.',
        'Convert the resulting integer back to a letter while preserving case and non-alphabetic characters.',
      ],
      keyType: 'A single integer shift K in [1, 25] (historically K = 3).',
      symmetry: 'Symmetric — the exact same shift K is shared by sender and receiver.',
      limitations: [
        'Only 25 non-trivial keys exist, making brute-force cryptanalysis trivial in milliseconds.',
        'Preserves single-letter frequency distribution (e.g., E, T, A remain easy to identify).',
        'Provides zero real-world confidentiality; strictly for educational study.',
      ],
      example:
        'With K = 3, plaintext "meet me after the toga party" encrypts to ciphertext "PHHW PH DIWHU WKH WRJD SDUWB" (m=12 → 15=P, e=4 → 7=H, etc.).',
    },
  },
  {
    id: 'playfair',
    name: 'Playfair Cipher',
    category: 'classical',
    badge: 'Polygraphic Digraph',
    badgeTone: 'cyan',
    keySummary: 'Keyword → 5×5 letter matrix',
    paradigm: 'Symmetric (Single-Key)',
    shortDesc:
      'Encrypts pairs of letters (digraphs) using geometric row, column, and rectangle rules on a 5×5 matrix.',
    education: {
      whatIs:
        'Invented by Sir Charles Wheatstone and popularized by Lord Playfair in 1854, the Playfair Cipher is a polygraphic substitution cipher that encrypts two-letter pairs (digraphs) rather than single characters.',
      howItWorks:
        'A 5×5 matrix is constructed from a keyword (merging I and J into one cell) followed by the remaining letters of the alphabet. Plaintext is sanitized and split into non-repeating pairs, then transformed using three geometric rules on the grid.',
      steps: [
        'Build the 5×5 grid: sanitize keyword (uppercase, J → I, remove duplicates) and fill remaining letters A–Z.',
        'Preprocess plaintext: remove non-letters, uppercase, J → I, insert "X" between identical letters in a pair (e.g., LL → LX L...), and pad odd lengths with "X" (or "Z" if ending in "X").',
        'Apply rules per pair: Same Row → shift right (decrypt: left); Same Column → shift down (decrypt: up); Different Row & Column → Rectangle corner swap (same row, other letter’s column).',
        'On decryption, interpret contextual filler "X" characters manually (e.g., BA LX LO ON → BALLOON).',
      ],
      keyType: 'An alphabetic keyword used to generate a 5×5 permutation grid.',
      symmetry: 'Symmetric — sender and receiver share the same keyword and 5×5 grid.',
      limitations: [
        'Effective state space is only 25 × 24 = 600 digraphs, trivial for modern CPUs to exhaust.',
        'Digraph frequency analysis (e.g., common English pairs TH, HE, IN, ER) still breaks long ciphertexts.',
        'Known-plaintext digraph pairs leak structural rows/columns of the 5×5 matrix.',
      ],
      example:
        'Keyword MONARCHY, Plaintext "BALLOON" → preprocessed digraphs "BA LX LO ON" → Ciphertext "IB SU PM NA".',
    },
  },
  {
    id: 'hill',
    name: 'Hill Cipher',
    category: 'classical',
    badge: 'Modular Linear Algebra',
    badgeTone: 'cyan',
    keySummary: 'Invertible n×n matrix mod 26',
    paradigm: 'Symmetric (Single-Key)',
    shortDesc:
      'Applies n×n matrix multiplication over Z₂₆ to encrypt n-letter blocks simultaneously.',
    education: {
      whatIs:
        'Developed by mathematician Lester S. Hill in 1929, the Hill Cipher was the first cryptographic system built on formal linear algebra—applying invertible n×n matrices over Z₂₆.',
      howItWorks:
        'Letters A–Z are mapped to integers 0–25 and grouped into column vectors P of size n. Encryption computes C ≡ (K · P) (mod 26). Decryption requires computing the modular inverse matrix K⁻¹ ≡ det(K)⁻¹ · adj(K) (mod 26) using the Extended Euclidean Algorithm.',
      steps: [
        'Choose an n×n key matrix K (2×2 or 3×3) and verify gcd(det(K) mod 26, 26) = 1 (det mod 26 cannot be divisible by 2 or 13).',
        'Convert sanitized uppercase plaintext into blocks of length n (padding incomplete trailing blocks with "X" = 23).',
        'Multiply each column vector P by K modulo 26 to produce ciphertext vector C.',
        'To decrypt, compute det(K)⁻¹ mod 26 and adj(K) mod 26 to obtain K⁻¹, then compute P ≡ (K⁻¹ · C) (mod 26).',
      ],
      keyType: 'An n×n integer matrix K invertible modulo 26.',
      symmetry: 'Symmetric — sender uses K and receiver derives K⁻¹ from the same shared matrix K.',
      limitations: [
        'Strictly linear transformation: completely vulnerable to a Known-Plaintext Attack (KPA).',
        'Capturing just n independent plaintext–ciphertext vector pairs lets an attacker solve K = C · P⁻¹ (mod 26) in O(n³).',
        'Pedagogical cipher only; modern ciphers like AES add non-linear S-boxes to defeat linear algebra attacks.',
      ],
      example:
        'With 2×2 key K = [[9, 4], [5, 7]] (det = 17, 17⁻¹ = 23 mod 26, K⁻¹ = [[5, 12], [15, 25]]), "ACT" pads to "ACTX" and encrypts to "IODW".',
    },
  },
  {
    id: 'des',
    name: 'DES (Data Encryption Standard)',
    category: 'symmetric',
    badge: 'Feistel Block Cipher (Obsolete)',
    badgeTone: 'gold',
    keySummary: '64-bit key (56 effective bits)',
    paradigm: 'Symmetric (Single-Key)',
    shortDesc:
      'Classic 1977 16-round Feistel network operating on 64-bit blocks with 48-bit round subkeys.',
    education: {
      whatIs:
        'Issued in 1977 by NBS (now NIST) as FIPS 46, the Data Encryption Standard (DES / DEA) was the dominant symmetric block cipher until AES replaced it in 2001.',
      howItWorks:
        'DES processes 64-bit blocks through an Initial Permutation (IP), 16 Feistel rounds alternating confusion and diffusion via round function F (Expansion E, XOR with 48-bit subkey, 8 S-boxes, Permutation P), a 32-bit swap, and Inverse Initial Permutation (IP⁻¹).',
      steps: [
        'Key Schedule: apply PC-1 to extract 56 effective bits from the 64-bit key, then perform 16 rounds of circular left shifts (1 bit in rounds 1, 2, 9, 16; 2 bits otherwise) and PC-2 to produce 48-bit subkeys K₁…K₁₆.',
        'Apply Initial Permutation (IP) to the 64-bit plaintext block and split into L₀ (32 bits) and R₀ (32 bits).',
        'For rounds i = 1..16: Lᵢ = Rᵢ₋₁ and Rᵢ = Lᵢ₋₁ ⊕ F(Rᵢ₋₁, Kᵢ).',
        'Swap final halves (R₁₆ || L₁₆) and apply IP⁻¹. Decryption uses the identical pipeline with subkeys in reverse order (K₁₆…K₁).',
      ],
      keyType: '64-bit key input (every 8th bit is a parity/ignored bit, leaving 56 effective key bits).',
      symmetry: 'Symmetric — identical key generates K₁…K₁₆ for both encryption and reversed-key decryption.',
      limitations: [
        'OBSOLETE: 56-bit key space (2⁵⁶ ≈ 7.2 × 10¹⁶ keys) is vulnerable to exhaustive brute-force search.',
        'Small 64-bit block size is unsuitable for large modern data volumes.',
        'Must never be used to protect real-world sensitive data; superseded by AES.',
      ],
      example:
        'Stallings Table 4.2: Plaintext 02468aceeca86420 with Key 0f1571c947d9e859 yields IP=(5a005a00, 3cf03c0f) and Ciphertext da02ce3a89ecac3b.',
    },
  },
  {
    id: 'aes',
    name: 'AES (Advanced Encryption Standard)',
    category: 'symmetric',
    badge: 'Modern SPN Block Cipher',
    badgeTone: 'blue',
    keySummary: '128 / 192 / 256-bit key',
    paradigm: 'Symmetric (Single-Key)',
    shortDesc:
      'NIST standard 128-bit block cipher operating on a 4×4 byte State matrix over GF(2⁸).',
    education: {
      whatIs:
        'Adopted in 2001 as the successor to DES, the Advanced Encryption Standard (AES / Rijndael) is a symmetric Substitution–Permutation Network block cipher operating on 128-bit blocks represented as a 4×4 column-major byte State.',
      howItWorks:
        'All byte arithmetic occurs in the finite field GF(2⁸). Depending on key size (128, 192, or 256 bits), AES executes 10, 12, or 14 rounds combining SubBytes (non-linear S-box), ShiftRows (row permutation), MixColumns (GF(2⁸) column mixing), and AddRoundKey (XOR with expanded round key).',
      steps: [
        'Expand the cipher key into 44, 52, or 60 32-bit words (for 128/192/256-bit keys) using RotWord, SubWord, and Rcon.',
        'Initial Round 0: XOR the 16-byte State with the first round key (AddRoundKey).',
        'Rounds 1 to N−1: apply SubBytes → ShiftRows → MixColumns → AddRoundKey.',
        'Final Round N: apply SubBytes → ShiftRows → AddRoundKey (omitting MixColumns). Decryption applies InvShiftRows, InvSubBytes, AddRoundKey, and InvMixColumns in reverse round order.',
      ],
      keyType: '128-bit (10 rounds), 192-bit (12 rounds), or 256-bit (14 rounds) secret key.',
      symmetry: 'Symmetric — same key is expanded and used in reverse round order for decryption.',
      limitations: [
        'Raw ECB mode shown for single-block state tracing leaks patterns across identical plaintext blocks; real systems use authenticated modes like AES-GCM.',
        'Requires secure key distribution (often solved via Hybrid Encryption with RSA or ECDHE).',
        'Side-channel attacks (timing/cache) require constant-time implementations in production.',
      ],
      example:
        'Stallings Table 6.4 (AES-128): PT 0123456789abcdeffedcba9876543210 + Key 0f1571c947d9e8590cb7add6af7f6798 → CT ff0b844a0853bf7c6934ab4364148fb9.',
    },
  },
  {
    id: 'rsa',
    name: 'RSA (Rivest–Shamir–Adleman)',
    category: 'asymmetric',
    badge: 'Public-Key Cryptography',
    badgeTone: 'pink',
    keySummary: 'Public (e, n) & Private (d, n)',
    paradigm: 'Asymmetric (Two-Key)',
    shortDesc:
      'Asymmetric algorithm relying on the difficulty of factoring n = p × q, using modular exponentiation.',
    education: {
      whatIs:
        'Named after Ron Rivest, Adi Shamir, and Leonard Adleman, RSA is a foundational public-key cryptosystem whose security rests on the computational difficulty of factoring a large composite modulus n = p × q.',
      howItWorks:
        'Key generation creates a Public Key (e, n) that anyone can use to encrypt messages, and a mathematically linked Private Key (d, n) kept secret by the receiver to decrypt them via modular exponentiation.',
      steps: [
        'Choose two distinct prime numbers p and q, then compute n = p × q.',
        'Compute Euler’s Totient φ(n) = (p − 1)(q − 1).',
        'Choose public exponent e such that 1 < e < φ(n) and gcd(e, φ(n)) = 1.',
        'Compute private exponent d such that d × e ≡ 1 (mod φ(n)) via the Extended Euclidean Algorithm.',
        'Encrypt with C = Mᵉ mod n (requiring 0 ≤ M < n); decrypt with M = Cᵈ mod n.',
      ],
      keyType: 'Asymmetric key pair: Public Key (e, n) and Private Key (d, n), keeping p, q, d secret.',
      symmetry: 'Asymmetric — sender encrypts with receiver’s Public Key; only receiver’s Private Key decrypts.',
      limitations: [
        'EDUCATIONAL DEMO ONLY: Small classroom primes are trivially factored; real systems require ≥ 2048-bit primes.',
        'Raw textbook RSA without padding (RSA-OAEP for encryption, RSA-PSS for signatures) is insecure.',
        'Much slower than AES and size-limited (0 ≤ M < n), so real protocols use Hybrid Encryption.',
        'Large fault-tolerant quantum computers running Shor’s Algorithm could break RSA (driving Post-Quantum Cryptography like ML-KEM / ML-DSA).',
      ],
      example:
        'Worked Example 1: p = 3, q = 11 → n = 33, φ(n) = 20, e = 3, d = 7. Encrypt M = 4: C = 4³ mod 33 = 31. Decrypt: M = 31⁷ mod 33 = 4.',
    },
  },
  {
    id: 'hashing',
    name: 'Cryptographic Hashing',
    category: 'hashing',
    badge: 'One-Way Message Digest',
    badgeTone: 'cyan',
    keySummary: 'Keyless fixed-length digest',
    paradigm: 'One-Way (Not Encryption)',
    shortDesc:
      'Maps arbitrary-length messages to a fixed-length digest (e.g., 256-bit SHA-256) with no decryption.',
    education: {
      whatIs:
        'A cryptographic hash function deterministically maps input data of arbitrary length to a fixed-length output called a message digest or hash value (e.g., 256 bits / 64 hex characters for SHA-256).',
      howItWorks:
        'Using the browser’s Web Crypto API (crypto.subtle.digest), the UTF-8 message bytes are processed into a fixed-size digest. Because hashing is a many-to-one compression with preimage resistance, it is mathematically one-way and has NO decryption operation.',
      steps: [
        'Encode the input message as UTF-8 bytes.',
        'Select a supported Web Crypto digest algorithm (SHA-256 primary; SHA-384, SHA-512, or legacy SHA-1).',
        'Compute the fixed-length digest via crypto.subtle.digest().',
        'Observe the Avalanche Effect: changing even 1 character drastically alters ~50% of the digest bits.',
      ],
      keyType: 'No key required for ordinary hash functions (unlike HMAC or symmetric/asymmetric encryption).',
      symmetry: 'Neither symmetric nor asymmetric — hashing is NOT encryption and cannot be reversed.',
      limitations: [
        'Cannot be decrypted; never use hashing expecting to recover original plaintext.',
        'A plain hash sent beside a message does NOT protect against an active attacker (who can modify both message and hash); use HMAC or authenticated encryption (AES-GCM).',
        'SHA-1 is deprecated due to practical collision attacks; prefer SHA-256 or stronger.',
      ],
      example:
        'SHA-256("Hello Bob") = 2d6a12ffc0a952fbd09f8909de4e0e4b20ba2b906cd12ac22bbef4ee5bd9003e, whereas SHA-256("Hello Bob!") flips completely to 42ba8354db263a6a5a9f74d6b7ceb4c962a3d8fd58a41969e521eb0222455415.',
    },
  },
];

export function getAlgorithmById(id) {
  return ALGORITHMS.find((a) => a.id === id) || null;
}
