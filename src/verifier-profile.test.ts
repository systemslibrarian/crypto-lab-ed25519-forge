import { describe, expect, it } from 'vitest';
import { ed25519 } from '@noble/curves/ed25519.js';

function hexToBytes(hex: string): Uint8Array {
  const compact = hex.replace(/\s+/g, '');
  if (compact.length % 2 !== 0) throw new Error('odd-length hex');
  return Uint8Array.from(compact.match(/../g) ?? [], (byte) => Number.parseInt(byte, 16));
}

// Appendix C of Chalkias, Garillot and Nikolaenko, "Taming the many EdDSAs"
// (ePrint 2020/1244). These exact bytes cover the verifier edge classes the
// paper uses to distinguish implementations. The dependency is pinned by the
// lockfile; changing it must not silently change either acceptance profile.
const MANY_EDDSAS_VECTORS = [
  {
    id: 0,
    edge: 'small-order A and R; S = 0',
    message: '8c93255d71dcab10e8f379c26200f3c7bd5f09d9bc3068d3ef4edeb4853022b6',
    publicKey: 'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa',
    signature:
      'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a' +
      '0000000000000000000000000000000000000000000000000000000000000000',
  },
  {
    id: 1,
    edge: 'small-order A; mixed-order R',
    message: '9bd9f44f4dcc75bd531b56b2cd280b0bb38fc1cd6d1230e14861d861de092e79',
    publicKey: 'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa',
    signature:
      'f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43' +
      'a5bb704786be79fc476f91d3f3f89b03984d8068dcf1bb7dfc6637b45450ac04',
  },
  {
    id: 2,
    edge: 'mixed-order A; small-order R',
    message: 'aebf3f2601a0c8c5d39cc7d8911642f740b78168218da8471772b35f9d35b9ab',
    publicKey: 'f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43',
    signature:
      'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa' +
      '8c4bd45aecaca5b24fb97bc10ac27ac8751a7dfe1baff8b953ec9f5833ca260e',
  },
  {
    id: 3,
    edge: 'mixed-order A and R; both equations pass',
    message: '9bd9f44f4dcc75bd531b56b2cd280b0bb38fc1cd6d1230e14861d861de092e79',
    publicKey: 'cdb267ce40c5cd45306fa5d2f29731459387dbf9eb933b7bd5aed9a765b88d4d',
    signature:
      '9046a64750444938de19f227bb80485e92b83fdb4b6506c160484c016cc1852f' +
      '87909e14428a7a1d62e9f22f3d3ad7802db02eb2e688b6c52fcd6648a98bd009',
  },
  {
    id: 4,
    edge: 'cofactored-only equation',
    message: 'e47d62c63f830dc7a6851a0b1f33ae4bb2f507fb6cffec4011eaccd55b53f56c',
    publicKey: 'cdb267ce40c5cd45306fa5d2f29731459387dbf9eb933b7bd5aed9a765b88d4d',
    signature:
      '160a1cb0dc9c0258cd0a7d23e94d8fa878bcb1925f2c64246b2dee1796bed512' +
      '5ec6bc982a269b723e0668e540911a9a6a58921d6925e434ab10aa7940551a09',
  },
  {
    id: 5,
    edge: 'cofactored equation; catches premature hash reduction',
    message: 'e47d62c63f830dc7a6851a0b1f33ae4bb2f507fb6cffec4011eaccd55b53f56c',
    publicKey: 'cdb267ce40c5cd45306fa5d2f29731459387dbf9eb933b7bd5aed9a765b88d4d',
    signature:
      '21122a84e0b5fca4052f5b1235c80a537878b38f3142356b2c2384ebad4668b7' +
      'e40bc836dac0f71076f9abe3a53f9c03c1ceeeddb658d0030494ace586687405',
  },
  {
    id: 6,
    edge: 'non-canonical S above L',
    message: '85e241a07d148b41e47d62c63f830dc7a6851a0b1f33ae4bb2f507fb6cffec40',
    publicKey: '442aad9f089ad9e14647b1ef9099a1ff4798d78589e66f28eca69c11f582a623',
    signature:
      'e96f66be976d82e60150baecff9906684aebb1ef181f67a7189ac78ea23b6c0e' +
      '547f7690a0e2ddcd04d87dbc3490dc19b3b3052f7ff0538cb68afb369ba3a514',
  },
  {
    id: 7,
    edge: 'very large non-canonical S',
    message: '85e241a07d148b41e47d62c63f830dc7a6851a0b1f33ae4bb2f507fb6cffec40',
    publicKey: '442aad9f089ad9e14647b1ef9099a1ff4798d78589e66f28eca69c11f582a623',
    signature:
      '8ce5b96c8f26d0ab6c47958c9e68b937104cd36e13c33566acd2fe8d38aa1942' +
      '7e71f98a473474f2f13f06f97c20d58cc3f54b8bd0d272f42b695dd7e89a8c22',
  },
  {
    id: 8,
    edge: 'non-canonical R; first challenge transcript',
    message: '9bedc267423725d473888631ebf45988bad3db83851ee85c85e241a07d148b41',
    publicKey: 'f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43',
    signature:
      'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff' +
      '03be9678ac102edcd92b0210bb34d7428d12ffc5df5f37e359941266a4e35f0f',
  },
  {
    id: 9,
    edge: 'non-canonical R; second challenge transcript',
    message: '9bedc267423725d473888631ebf45988bad3db83851ee85c85e241a07d148b41',
    publicKey: 'f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43',
    signature:
      'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff' +
      'ca8c5b64cd208982aa38d4936621a4775aa233aa0505711d8fdcfdaa943d4908',
  },
  {
    id: 10,
    edge: 'non-canonical A; first challenge transcript',
    message: 'e96b7021eb39c1a163b6da4e3093dcd3f21387da4cc4572be588fafae23c155b',
    publicKey: 'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
    signature:
      'a9d55260f765261eb9b84e106f665e00b867287a761990d7135963ee0a7d59dc' +
      'a5bb704786be79fc476f91d3f3f89b03984d8068dcf1bb7dfc6637b45450ac04',
  },
  {
    id: 11,
    edge: 'non-canonical A; second challenge transcript',
    message: '39a591f5321bbe07fd5a23dc2f39d025d74526615746727ceefd6e82ae65c06f',
    publicKey: 'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
    signature:
      'a9d55260f765261eb9b84e106f665e00b867287a761990d7135963ee0a7d59dc' +
      'a5bb704786be79fc476f91d3f3f89b03984d8068dcf1bb7dfc6637b45450ac04',
  },
] as const;

function decodes(bytes: Uint8Array, zip215: boolean): boolean {
  try {
    ed25519.Point.fromBytes(bytes, zip215);
    return true;
  } catch {
    return false;
  }
}

function numberFromLittleEndian(bytes: Uint8Array): bigint {
  return Array.from(bytes).reduceRight((value, byte) => (value << 8n) | BigInt(byte), 0n);
}

const EXPECTED_PROFILE = [
  // id, ZIP215, strict, strict decodes A, strict decodes R, canonical S
  [0, true, false, true, true, true],
  [1, true, false, true, true, true],
  [2, true, true, true, true, true],
  [3, true, true, true, true, true],
  [4, true, true, true, true, true],
  [5, true, true, true, true, true],
  [6, false, false, true, true, false],
  [7, false, false, true, true, false],
  [8, false, false, true, false, true],
  [9, true, false, true, false, true],
  [10, true, false, false, true, true],
  [11, true, false, false, true, true],
] as const;

describe('installed @noble/curves Ed25519 verifier profile', () => {
  it('pins acceptance and rejection classes for both noble 2.4.0 modes', () => {
    const actual = MANY_EDDSAS_VECTORS.map((vector) => {
      const message = hexToBytes(vector.message);
      const publicKey = hexToBytes(vector.publicKey);
      const signature = hexToBytes(vector.signature);
      const r = signature.subarray(0, 32);
      const s = signature.subarray(32);
      return [
        vector.id,
        ed25519.verify(signature, message, publicKey),
        ed25519.verify(signature, message, publicKey, { zip215: false }),
        decodes(publicKey, false),
        decodes(r, false),
        numberFromLittleEndian(s) < ed25519.Point.Fn.ORDER,
      ] as const;
    });

    expect(actual).toEqual(EXPECTED_PROFILE);
  });

  it('distinguishes strict decoding, small-order-key, scalar and equation rejection', () => {
    const parsed = MANY_EDDSAS_VECTORS.map((vector) => {
      const publicKey = hexToBytes(vector.publicKey);
      const signature = hexToBytes(vector.signature);
      return {
        A: ed25519.Point.fromBytes(publicKey, true),
        strictDecodesA: decodes(publicKey, false),
        strictDecodesR: decodes(signature.subarray(0, 32), false),
        canonicalS:
          numberFromLittleEndian(signature.subarray(32)) < ed25519.Point.Fn.ORDER,
      };
    });

    // 0-1 decode in strict mode and have canonical S; noble's extra small-order-A
    // gate is what rejects them. This is distinct from a decoding failure.
    for (const id of [0, 1]) {
      expect(parsed[id].strictDecodesA).toBe(true);
      expect(parsed[id].strictDecodesR).toBe(true);
      expect(parsed[id].canonicalS).toBe(true);
      expect(parsed[id].A.isSmallOrder()).toBe(true);
    }

    // 6-7 reach point decoding but fail the mandatory S < L check.
    for (const id of [6, 7]) {
      expect(parsed[id].strictDecodesA).toBe(true);
      expect(parsed[id].strictDecodesR).toBe(true);
      expect(parsed[id].canonicalS).toBe(false);
    }

    // 8-9 are rejected by strict R decoding; 10-11 by strict A decoding.
    expect(parsed.slice(8, 10).every((entry) => !entry.strictDecodesR)).toBe(true);
    expect(parsed.slice(10, 12).every((entry) => !entry.strictDecodesA)).toBe(true);

    // ZIP215 decodes vector 8 but still rejects it at the verification equation;
    // vector 9's alternate challenge transcript passes.
    for (const id of [8, 9]) {
      const vector = MANY_EDDSAS_VECTORS[id];
      expect(decodes(hexToBytes(vector.signature).subarray(0, 32), true)).toBe(true);
    }
    expect(EXPECTED_PROFILE[8][1]).toBe(false);
    expect(EXPECTED_PROFILE[9][1]).toBe(true);
  });
});
