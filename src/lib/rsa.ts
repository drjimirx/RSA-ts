// Pure BigInt RSA implementation (educational).
// Supports key generation, encryption, and decryption of arbitrary UTF-8 text.

// ---------- BigInt math helpers ----------

export function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  if (mod === 1n) return 0n;
  let result = 1n;
  base = base % mod;
  if (base < 0n) base += mod;
  while (exp > 0n) {
    if (exp & 1n) result = (result * base) % mod;
    exp >>= 1n;
    base = (base * base) % mod;
  }
  return result;
}

function egcd(a: bigint, b: bigint): { g: bigint; x: bigint; y: bigint } {
  if (b === 0n) return { g: a, x: 1n, y: 0n };
  const { g, x: x1, y: y1 } = egcd(b, a % b);
  return { g, x: y1, y: x1 - (a / b) * y1 };
}

export function modInverse(a: bigint, m: bigint): bigint {
  const { g, x } = egcd(((a % m) + m) % m, m);
  if (g !== 1n) throw new Error("Modular inverse does not exist");
  return ((x % m) + m) % m;
}

function gcd(a: bigint, b: bigint): bigint {
  a = a < 0n ? -a : a;
  b = b < 0n ? -b : b;
  while (b) {
    [a, b] = [b, a % b];
  }
  return a;
}

// ---------- Random BigInt + primality ----------

function randomBytes(n: number): Uint8Array {
  const arr = new Uint8Array(n);
  crypto.getRandomValues(arr);
  return arr;
}

function randomBigInt(bits: number): bigint {
  const bytes = Math.ceil(bits / 8);
  const arr = randomBytes(bytes);
  // Trim to exact bit length
  const extraBits = bytes * 8 - bits;
  arr[0] &= 0xff >> extraBits;
  // Force top bit so the number is exactly `bits` long
  arr[0] |= 1 << (7 - extraBits);
  // Force odd
  arr[arr.length - 1] |= 1;
  let result = 0n;
  for (const b of arr) result = (result << 8n) | BigInt(b);
  return result;
}

function randomBigIntRange(min: bigint, max: bigint): bigint {
  // returns r in [min, max)
  const range = max - min;
  const bits = range.toString(2).length;
  while (true) {
    const bytes = Math.ceil(bits / 8);
    const arr = randomBytes(bytes);
    const extraBits = bytes * 8 - bits;
    arr[0] &= 0xff >> extraBits;
    let r = 0n;
    for (const b of arr) r = (r << 8n) | BigInt(b);
    if (r < range) return min + r;
  }
}

const SMALL_PRIMES = [
  2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n, 41n, 43n, 47n, 53n,
  59n, 61n, 67n, 71n, 73n, 79n, 83n, 89n, 97n, 101n, 103n, 107n, 109n, 113n,
  127n, 131n, 137n, 139n, 149n, 151n, 157n, 163n, 167n, 173n, 179n, 181n, 191n,
  193n, 197n, 199n, 211n, 223n, 227n, 229n, 233n, 239n, 241n, 251n,
];

function millerRabin(n: bigint, rounds = 20): boolean {
  if (n < 2n) return false;
  for (const p of SMALL_PRIMES) {
    if (n === p) return true;
    if (n % p === 0n) return false;
  }
  // Write n-1 as d * 2^r
  let d = n - 1n;
  let r = 0n;
  while ((d & 1n) === 0n) {
    d >>= 1n;
    r += 1n;
  }

  WitnessLoop: for (let i = 0; i < rounds; i++) {
    const a = randomBigIntRange(2n, n - 1n);
    let x = modPow(a, d, n);
    if (x === 1n || x === n - 1n) continue;
    for (let j = 0n; j < r - 1n; j++) {
      x = (x * x) % n;
      if (x === n - 1n) continue WitnessLoop;
    }
    return false;
  }
  return true;
}

export function generatePrime(bits: number): bigint {
  while (true) {
    const candidate = randomBigInt(bits);
    // quick small-prime filter
    let composite = false;
    for (const p of SMALL_PRIMES) {
      if (candidate === p) return candidate;
      if (candidate % p === 0n) {
        composite = true;
        break;
      }
    }
    if (composite) continue;
    if (millerRabin(candidate, 12)) return candidate;
  }
}

// ---------- RSA key generation ----------

export interface RSAKeyPair {
  n: bigint;
  e: bigint;
  d: bigint;
  p: bigint;
  q: bigint;
  bits: number;
}

export function generateKeyPair(bits: number): RSAKeyPair {
  const halfBits = Math.floor(bits / 2);
  const e = 65537n;

  let p: bigint;
  let q: bigint;
  let n: bigint;
  let phi: bigint;

  while (true) {
    p = generatePrime(halfBits);
    do {
      q = generatePrime(bits - halfBits);
    } while (q === p);
    n = p * q;
    // Make sure n has the right bit length
    if (n.toString(2).length !== bits) continue;
    phi = (p - 1n) * (q - 1n);
    if (gcd(e, phi) === 1n) break;
  }

  const d = modInverse(e, phi);
  return { n, e, d, p, q, bits };
}

// ---------- Encryption / Decryption ----------

// Convert bytes to BigInt (big-endian)
function bytesToBigInt(bytes: Uint8Array): bigint {
  let r = 0n;
  for (const b of bytes) r = (r << 8n) | BigInt(b);
  return r;
}

// Convert BigInt to fixed-length big-endian byte array
function bigIntToBytes(num: bigint, length: number): Uint8Array {
  const out = new Uint8Array(length);
  let n = num;
  for (let i = length - 1; i >= 0; i--) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
}

// Convert bytes to lowercase hex string
function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.replace(/\s+/g, "");
  if (clean.length % 2 !== 0) throw new Error("Invalid hex string length");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    const b = parseInt(clean.substr(i * 2, 2), 16);
    if (Number.isNaN(b)) throw new Error("Invalid hex character");
    out[i] = b;
  }
  return out;
}

// Encrypt UTF-8 text using a public key.
// Strategy: split UTF-8 bytes into blocks of (chunkBytes) length.
// Output: hex-encoded, fixed-width per cipher block, separated by spaces,
// with a tiny header "RSA1:<chunkBytes>:<cipherBytes>:" so decryption knows
// the chunk size used (the last plaintext chunk length is encoded in the
// first byte of each plaintext block as its actual length).
export function encryptText(plaintext: string, n: bigint, e: bigint): string {
  const nBits = n.toString(2).length;
  const nBytes = Math.ceil(nBits / 8);
  // Reserve 1 byte for length prefix, and ensure m < n by limiting chunk size.
  // Use chunkBytes = nBytes - 2 to be safe.
  const chunkBytes = Math.max(1, nBytes - 2);
  const cipherBytes = nBytes;

  const utf8 = new TextEncoder().encode(plaintext);

  const cipherHexBlocks: string[] = [];
  for (let i = 0; i < utf8.length; i += chunkBytes) {
    const slice = utf8.slice(i, i + chunkBytes);
    // Prepend length byte so trailing zeros are preserved
    const block = new Uint8Array(slice.length + 1);
    block[0] = slice.length;
    block.set(slice, 1);
    const m = bytesToBigInt(block);
    if (m >= n) throw new Error("Message block >= modulus; key too small");
    const c = modPow(m, e, n);
    cipherHexBlocks.push(bytesToHex(bigIntToBytes(c, cipherBytes)));
  }

  return `RSA1:${chunkBytes}:${cipherBytes}:${cipherHexBlocks.join(" ")}`;
}

export function decryptText(ciphertext: string, n: bigint, d: bigint): string {
  const trimmed = ciphertext.trim();
  if (!trimmed.startsWith("RSA1:")) {
    throw new Error("Invalid ciphertext format (missing RSA1 header)");
  }
  const parts = trimmed.split(":");
  if (parts.length < 4) throw new Error("Invalid ciphertext header");
  const cipherBytes = parseInt(parts[2], 10);
  const payload = parts.slice(3).join(":").trim();
  if (!payload) return "";

  const hexBlocks = payload.split(/\s+/);
  const outBytes: number[] = [];
  for (const hex of hexBlocks) {
    const bytes = hexToBytes(hex);
    const c = bytesToBigInt(bytes);
    const m = modPow(c, d, n);
    const block = bigIntToBytes(m, cipherBytes);
    // Find the length-prefix byte (first non-zero from the left for short blocks)
    let start = 0;
    while (start < block.length && block[start] === 0) start++;
    if (start >= block.length) continue;
    const len = block[start];
    const data = block.slice(start + 1, start + 1 + len);
    for (const b of data) outBytes.push(b);
  }

  return new TextDecoder().decode(new Uint8Array(outBytes));
}

// ---------- Key serialization ----------

export function keyToString(parts: Record<string, bigint>): string {
  return Object.entries(parts)
    .map(([k, v]) => `${k}=${v.toString(16)}`)
    .join("\n");
}

export function parseKeyString(s: string): Record<string, bigint> {
  const out: Record<string, bigint> = {};
  for (const line of s.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const eq = trimmed.indexOf("=");
    if (eq === -1) continue;
    const k = trimmed.slice(0, eq).trim();
    const v = trimmed.slice(eq + 1).trim();
    try {
      out[k] = BigInt("0x" + v);
    } catch {
      throw new Error(`Invalid value for ${k}`);
    }
  }
  return out;
}
