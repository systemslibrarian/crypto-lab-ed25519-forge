/**
 * Challenge game: make a signature for a public key of small order that ZIP215 mode accepts
 * and strict mode rejects.
 *
 * Every game writes a new message and picks one of the seven small-order keys that the exhibit
 * in the "Pitfalls & ZIP215" tab uses. The answer is judged by the same two verification modes
 * as in that exhibit. Nothing here re-implements their rules.
 *
 * When does ZIP215 mode accept? It checks that 8·(R + k·A − S·B) is the zero point. The key A
 * has small order, so 8·k·A is already the zero point and the message (which only changes k)
 * no longer matters. What is left is 8·(R − S·B). It is the zero point exactly when R is S·B
 * or S·B plus a small-order point. Strict mode rejects every small-order key before it looks
 * at that equation, so it never accepts, whatever the message is.
 */

import { ED25519_TORSION_SUBGROUP, ed25519 } from '@noble/curves/ed25519.js';
import {
  createBudgetedGame,
  hexString,
  type KitJudgement,
  type StudentGame,
} from 'crypto-lab-hidden-bit/experiments';

import { generateKeypair, verifySignature } from '../forge';
import { INFO_LIMIT, MULTIPLY_LIMIT } from './limits';

/** A signature is R (32 bytes) followed by S (32 bytes). */
const HALF = 32;
const SIGNATURE_LENGTH = 2 * HALF;

/** What one game asks the student to sign for. */
export interface Target {
  readonly message: string;
  readonly publicKey: Uint8Array;
}

export interface SignatureEvaluation {
  /** ZIP215 mode accepted the signature for this message and key. */
  readonly zip215Accepts: boolean;
  /** The second half, S, is not the number 0. */
  readonly sIsNotZero: boolean;
  /** Strict mode rejected the same bytes. */
  readonly strictRejects: boolean;
  readonly won: boolean;
}

const fromHex = (hex: string): Uint8Array =>
  Uint8Array.from(hex.match(/../g) ?? [], (pair) => Number.parseInt(pair, 16));

const readNumber = (bytes: Uint8Array): bigint =>
  bytes.reduceRight((value, byte) => (value << 8n) | BigInt(byte), 0n);

/** The encodings of the eight points that become the zero point when multiplied by 8. */
export function smallOrderPoints(): Uint8Array[] {
  return ED25519_TORSION_SUBGROUP.map(fromHex);
}

/** A new message, and a key drawn from the seven small-order points that are not the zero point. */
export function freshTarget(): Target {
  const random = crypto.getRandomValues(new Uint8Array(6));
  const amount = 2 + random[0] + 256 * random[1];
  let index = 0;
  while (index === 0) index = crypto.getRandomValues(new Uint8Array(1))[0] & 7;
  return {
    message: `Pay ${amount} coins to user-${hexString(random.subarray(2))}`,
    publicKey: smallOrderPoints()[index],
  };
}

/** Run both verification modes on the same bytes and state each win condition separately. */
export function evaluateSignature(signature: Uint8Array, target: Target): SignatureEvaluation {
  const { message, publicKey } = target;
  const zip215Accepts = verifySignature(message, signature, publicKey);
  const sIsNotZero = signature.subarray(HALF).some((byte) => byte !== 0);
  const strictRejects = !ed25519.verify(signature, new TextEncoder().encode(message), publicKey, { zip215: false });
  return { zip215Accepts, sIsNotZero, strictRejects, won: zip215Accepts && sIsNotZero && strictRejects };
}

/** Say why ZIP215 mode rejected, in plain words. */
function rejectionReason(signature: Uint8Array): string {
  if (readNumber(signature.subarray(HALF)) >= ed25519.Point.Fn.ORDER) {
    return 'The second half, S, is too large. Use a number from 1 to 2**252, written as 32 bytes with the lowest byte first.';
  }
  try {
    ed25519.Point.fromBytes(signature.subarray(0, HALF), true);
  } catch {
    return 'The first half, R, is not a point on the curve.';
  }
  return 'R does not fit S: 8 · (R + k·A − S·B) is not the zero point.';
}

/** Say what happened, naming the first condition that failed. */
export function explainSignature(
  result: SignatureEvaluation,
  signature: Uint8Array,
  target: Target,
): { readonly title: string; readonly detail: string } {
  if (!result.zip215Accepts) {
    return { title: 'ZIP215 mode rejected this signature', detail: rejectionReason(signature) };
  }
  if (!result.sIsNotZero) {
    return {
      title: 'Accepted, but S is 0',
      detail: 'This exercise does not count S = 0, because then even 64 zero bytes are accepted. Choose a number S that is 1 or more, and find the R that fits it.',
    };
  }
  if (!result.strictRejects) {
    return {
      title: 'Both modes accepted this signature',
      detail: 'Strict mode has to reject the same 64 bytes.',
    };
  }
  return {
    title: 'ZIP215 mode accepted, strict mode rejected',
    detail: `ZIP215 mode accepted your 64 bytes as a signature on "${target.message}". Strict mode rejected the same bytes, because the public key has small order.`,
  };
}

function readSignature(raw: unknown): Uint8Array {
  if (!(raw instanceof Uint8Array)) {
    throw new Error('forge(oracle) must return the signature as one bytes value of 64 bytes: R + S.');
  }
  if (raw.length !== SIGNATURE_LENGTH) {
    throw new Error(`forge(oracle) must return exactly ${SIGNATURE_LENGTH} bytes, 32 for R and 32 for S, but it returned ${raw.length}.`);
  }
  return raw;
}

function readScalar(raw: unknown): bigint {
  if (!(raw instanceof Uint8Array) || raw.length !== HALF) {
    throw new Error('oracle.multiply_base(s) needs S as one bytes value of exactly 32 bytes, for example (5).to_bytes(32, "little").');
  }
  const scalar = readNumber(raw);
  if (scalar >= ed25519.Point.Fn.ORDER) {
    throw new Error('oracle.multiply_base(s): S is too large. Use a number up to 2**252, with the lowest byte first ("little").');
  }
  return scalar;
}

export interface SmallOrderOptions {
  /** A fixed message and key for tests. Real games always make new ones. */
  readonly target?: Target;
}

/** One fresh game for the browser Challenge. */
export function createSmallOrderChallenge(options: SmallOrderOptions = {}): StudentGame<Uint8Array> {
  const target = options.target ?? freshTarget();
  // Made in the normal way. The secret half is not kept.
  const normalKey = generateKeypair().publicKey;

  return createBudgetedGame<Uint8Array>({
    budget: MULTIPLY_LIMIT,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument) {
          if (!Array.isArray(argument) || argument.length > 0) {
            throw new Error('Call oracle.info() with nothing between the parentheses.');
          }
          return {
            message: target.message,
            public_key: target.publicKey,
            small_order_points: smallOrderPoints(),
          };
        },
      },
      multiply_base: {
        counted: true,
        run: (argument) => ed25519.Point.BASE.multiplyUnsafe(readScalar(argument)).toBytes(),
      },
    },
    parseResult: readSignature,
    judge(signature): KitJudgement {
      const result = evaluateSignature(signature, target);
      const { title, detail } = explainSignature(result, signature, target);
      const normalAccepts = verifySignature(target.message, signature, normalKey);
      return {
        won: result.won,
        title,
        detail: result.zip215Accepts
          ? `${detail} Under a normal public key, ZIP215 mode ${normalAccepts ? 'accepted' : 'rejected'} the same 64 bytes.`
          : detail,
        record: {
          message: target.message,
          public_key: hexString(target.publicKey),
          returned_r: hexString(signature.subarray(0, HALF)),
          returned_s: hexString(signature.subarray(HALF)),
          zip215_mode: result.zip215Accepts ? 'accept' : 'reject',
          strict_mode: result.strictRejects ? 'reject' : 'accept',
          s_is_not_zero: result.sIsNotZero,
          normal_key_zip215_mode: normalAccepts ? 'accept' : 'reject',
        },
      };
    },
  });
}
