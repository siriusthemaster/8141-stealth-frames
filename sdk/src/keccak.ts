// Pure-TypeScript Ethereum Keccak-256 (FIPS-202 sponge with 0x01 Keccak padding)
// Author: Sirius (@siriusthemaster)

const MASK64 = 0xffffffffffffffffn;

const RC: readonly bigint[] = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];

const RHO_OFFSETS: readonly bigint[] = [
  0n, 1n, 62n, 28n, 27n,
  36n, 44n, 6n, 55n, 20n,
  3n, 10n, 43n, 25n, 39n,
  41n, 45n, 15n, 21n, 8n,
  18n, 2n, 61n, 56n, 14n,
];

function rotl64(x: bigint, n: bigint): bigint {
  if (n === 0n) return x;
  return ((x << n) | (x >> (64n - n))) & MASK64;
}

function keccakF1600(state: bigint[]): void {
  const C = new Array<bigint>(5);
  const D = new Array<bigint>(5);
  const B = new Array<bigint>(25);

  for (let round = 0; round < 24; round++) {
    // Theta
    for (let x = 0; x < 5; x++) {
      C[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
    }
    for (let x = 0; x < 5; x++) {
      D[x] = C[(x + 4) % 5] ^ rotl64(C[(x + 1) % 5], 1n);
    }
    for (let y = 0; y < 5; y++) {
      for (let x = 0; x < 5; x++) {
        state[x + 5 * y] ^= D[x];
      }
    }

    // Rho and Pi
    for (let y = 0; y < 5; y++) {
      for (let x = 0; x < 5; x++) {
        const idx = x + 5 * y;
        const newX = y;
        const newY = (2 * x + 3 * y) % 5;
        B[newX + 5 * newY] = rotl64(state[idx], RHO_OFFSETS[idx]);
      }
    }

    // Chi
    for (let y = 0; y < 5; y++) {
      const y5 = 5 * y;
      for (let x = 0; x < 5; x++) {
        state[x + y5] = B[x + y5] ^ ((~B[((x + 1) % 5) + y5] & MASK64) & B[((x + 2) % 5) + y5]);
      }
    }

    // Iota
    state[0] ^= RC[round];
  }
}

export function keccak256Bytes(input: Uint8Array): Uint8Array {
  const rate = 136; // 1088 bits for Keccak-256
  const state = new Array<bigint>(25).fill(0n);

  // Pad input with 0x01 ... 0x80
  const rem = input.length % rate;
  const padLen = rate - rem;
  const padded = new Uint8Array(input.length + padLen);
  padded.set(input, 0);
  padded[input.length] ^= 0x01;
  padded[padded.length - 1] ^= 0x80;

  // Absorb
  for (let offset = 0; offset < padded.length; offset += rate) {
    for (let i = 0; i < rate / 8; i++) {
      const b = offset + i * 8;
      const lane =
        BigInt(padded[b]) |
        (BigInt(padded[b + 1]) << 8n) |
        (BigInt(padded[b + 2]) << 16n) |
        (BigInt(padded[b + 3]) << 24n) |
        (BigInt(padded[b + 4]) << 32n) |
        (BigInt(padded[b + 5]) << 40n) |
        (BigInt(padded[b + 6]) << 48n) |
        (BigInt(padded[b + 7]) << 56n);
      state[i] ^= lane;
    }
    keccakF1600(state);
  }

  // Squeeze 32 bytes
  const out = new Uint8Array(32);
  for (let i = 0; i < 4; i++) {
    let lane = state[i];
    for (let j = 0; j < 8; j++) {
      out[i * 8 + j] = Number(lane & 0xffn);
      lane >>= 8n;
    }
  }
  return out;
}

export function keccak256Hex(input: Uint8Array): string {
  return bytesToHex(keccak256Bytes(input));
}

export function utf8ToBytes(str: string): Uint8Array {
  return new TextEncoder().encode(str);
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0) {
    throw new Error("Invalid hex length");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    const byte = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(byte)) throw new Error("Invalid hex character");
    out[i] = byte;
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "0x";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

export function encodeUint256(value: bigint): Uint8Array {
  if (value < 0n) throw new Error("uint256 cannot be negative");
  const hex = value.toString(16).padStart(64, "0");
  if (hex.length > 64) throw new Error("uint256 overflow");
  return hexToBytes(hex);
}

export function encodeAddress(address: string): Uint8Array {
  const raw = hexToBytes(address);
  if (raw.length !== 20) throw new Error("Invalid Ethereum address length");
  const out = new Uint8Array(32);
  out.set(raw, 12);
  return out;
}

export function encodeBytes32(hex: string): Uint8Array {
  const raw = hexToBytes(hex);
  if (raw.length !== 32) throw new Error("Invalid bytes32 length");
  return raw;
}

export function encodeBytes1(byteVal: number): Uint8Array {
  const out = new Uint8Array(32);
  out[0] = byteVal & 0xff;
  return out;
}
