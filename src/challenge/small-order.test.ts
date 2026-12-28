import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';
import { ED25519_TORSION_SUBGROUP, ed25519 } from '@noble/curves/ed25519.js';
import { describe, expect, it } from 'vitest';

/** Computed with the Python code printed in RFC 8032 and with published test vectors. */
import fixture from '../../python/fixtures/small-order.json';
import { forgeCofactorSignature } from '../forge';
import { INFO_LIMIT, MULTIPLY_LIMIT } from './limits';
import {
  createSmallOrderChallenge,
  evaluateSignature,
  explainSignature,
  freshTarget,
  smallOrderPoints,
  type Target,
} from './small-order';

const fromHex = (hex: string): Uint8Array =>
  Uint8Array.from(hex.match(/../g) ?? [], (pair) => Number.parseInt(pair, 16));
const toHex = (bytes: Uint8Array): string =>
  Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
/** A number as 32 bytes, lowest byte first. */
const littleEndian = (value: bigint): Uint8Array =>
  Uint8Array.from({ length: 32 }, (_, index) => Number((value >> BigInt(8 * index)) & 255n));
const join = (r: Uint8Array, s: Uint8Array): Uint8Array => Uint8Array.from([...r, ...s]);

const TARGET: Target = { message: fixture.message, publicKey: fromHex(fixture.public_key) };
const NORMAL: Target = { message: fixture.normal_key.message, publicKey: fromHex(fixture.normal_key.public_key) };
const answer = (name: string): Uint8Array =>
  fromHex(fixture.answers.find((entry) => entry.name === name)!.signature);

interface Info {
  message: string;
  public_key: Uint8Array;
  small_order_points: Uint8Array[];
}
const info = async (game: StudentGame<Uint8Array>): Promise<Info> =>
  await game.oracles.info([]) as unknown as Info;
const multiplyBase = async (game: StudentGame<Uint8Array>, s: Uint8Array): Promise<Uint8Array> =>
  await game.oracles.multiply_base(s) as Uint8Array;

/** The solution: choose S, then ask for the R that fits it. */
async function solve(game: StudentGame<Uint8Array>, s = 12345n): Promise<Uint8Array> {
  const second = littleEndian(s);
  return join(await multiplyBase(game, second), second);
}

describe('small-order Challenge', () => {
  it('pins the limits and gives out the message, the key and the eight small-order points', async () => {
    expect([INFO_LIMIT, MULTIPLY_LIMIT]).toEqual([8, 8]);
    const game = createSmallOrderChallenge({ target: TARGET });
    expect(Object.keys(game.oracles)).toEqual(['info', 'multiply_base']);
    const given = await info(game);
    expect(Object.keys(given)).toEqual(['message', 'public_key', 'small_order_points']);
    expect(given.message).toBe(fixture.message);
    expect(toHex(given.public_key)).toBe(fixture.public_key);
    expect(given.small_order_points.map(toHex).sort())
      .toEqual(fixture.small_order_points.map((point) => point.encoding).sort());
    expect(given.small_order_points.map(toHex)).toEqual([...ED25519_TORSION_SUBGROUP]);
  });

  it('multiplies the base point as RFC 8032 section 7.1 requires', async () => {
    const game = createSmallOrderChallenge({ target: TARGET });
    for (const { s, point } of fixture.multiples) {
      expect(toHex(await multiplyBase(game, fromHex(s))), s).toBe(point);
    }
  });

  it('judges the computed answers and the published vectors as the fixture requires', () => {
    for (const row of fixture.answers) {
      const result = evaluateSignature(fromHex(row.signature), TARGET);
      expect(result, row.name).toEqual({
        zip215Accepts: row.zip215,
        sIsNotZero: !row.s_is_zero,
        strictRejects: !row.strict,
        won: row.zip215 && !row.s_is_zero && !row.strict,
      });
    }
    expect(fixture.answers.filter((row) => row.zip215 && !row.s_is_zero)).toHaveLength(2);
    expect(fixture.speccheck).toHaveLength(12);
    for (const row of fixture.speccheck) {
      const [signature, message, key] = [row.signature, row.message, row.public_key].map(fromHex);
      expect(ed25519.verify(signature, message, key)).toBe(row.zip215);
      expect(ed25519.verify(signature, message, key, { zip215: false })).toBe(row.strict);
    }
  });

  it('is won in every fresh game by R = S·B, and never by an R that does not fit S', async () => {
    for (let trial = 0; trial < 10; trial += 1) {
      const game = createSmallOrderChallenge();
      const outcome = await game.finish(game.parseResult(await solve(game, BigInt(trial) + 1n)));
      expect(outcome).toMatchObject({ won: true, title: 'ZIP215 mode accepted, strict mode rejected' });
      expect(outcome.detail).toContain('Under a normal public key, ZIP215 mode rejected the same 64 bytes.');

      const control = createSmallOrderChallenge();
      const { public_key: key } = await info(control);
      const lost = await control.finish(control.parseResult(join(key, littleEndian(12345n))));
      expect(lost).toMatchObject({ won: false, title: 'ZIP215 mode rejected this signature' });
      expect(lost.detail).not.toContain('normal public key');
    }
  });

  it('accepts the same bytes for every message and every small-order key, but not for a normal key', () => {
    const signature = answer('R fits S');
    for (const publicKey of smallOrderPoints()) {
      for (const message of ['', 'Pay 2 coins to user-00000000', freshTarget().message]) {
        expect(evaluateSignature(signature, { message, publicKey }).won).toBe(true);
      }
    }
    expect(evaluateSignature(signature, NORMAL)).toMatchObject({ zip215Accepts: false, won: false });
    const exhibit = forgeCofactorSignature('I never signed this', 3);
    expect(evaluateSignature(exhibit.signature, TARGET).won).toBe(true);
  });

  it('never gives a win to an answer without the idea', async () => {
    const points = smallOrderPoints();
    const one = littleEndian(1n);
    const target = freshTarget();
    const tries = [
      new Uint8Array(64), new Uint8Array(64).fill(1), new Uint8Array(64).fill(255),
      join(target.publicKey, target.publicKey), join(one, one),
      ...points.flatMap((point) => [join(point, new Uint8Array(32)), join(point, one), join(one, point)]),
      ...Array.from({ length: 20 }, () => crypto.getRandomValues(new Uint8Array(64))),
    ];
    for (const signature of tries) expect(evaluateSignature(signature, target).won, toHex(signature)).toBe(false);
  });

  it('writes a new message for every game and uses all seven small-order keys', () => {
    const targets = Array.from({ length: 300 }, freshTarget);
    expect(new Set(targets.map((target) => target.message)).size).toBe(300);
    for (const { message } of targets) expect(message).toMatch(/^Pay [1-9]\d{0,4} coins to user-[0-9a-f]{8}$/);
    expect(new Set(targets.map(({ message }) => message.split(' ')[1])).size).toBeGreaterThan(200);
    expect(new Set(targets.map(({ message }) => message.split('-')[1])).size).toBeGreaterThan(200);
    // A fixed key would be missing from this list with a chance below 7 · (6/7)^300, about 10^-19.
    const seen = new Set(targets.map((target) => toHex(target.publicKey)));
    expect([...seen].sort()).toEqual(ED25519_TORSION_SUBGROUP.slice(1).sort());
  });

  it('needs a ZIP215 yes, an S that is not 0 and a strict no, each on its own', () => {
    const check = (signature: Uint8Array, target = TARGET): unknown => evaluateSignature(signature, target);
    const all = { zip215Accepts: true, sIsNotZero: true, strictRejects: true, won: true };
    expect(check(answer('R fits S'))).toEqual(all);
    expect(check(answer('R does not fit S'))).toEqual({ ...all, zip215Accepts: false, won: false });
    expect(check(answer('64 zero bytes'))).toEqual({ ...all, sIsNotZero: false, won: false });
    // The published signature of RFC 8032 section 7.1 test 2, with its normal key: both modes accept.
    expect(check(fromHex(fixture.normal_key.signature), NORMAL)).toEqual({ ...all, strictRejects: false, won: false });
    // One non-zero byte anywhere in the second half is enough for "not 0".
    for (const position of [32, 45, 63]) {
      const signature = new Uint8Array(64);
      signature[position] = 1;
      expect(evaluateSignature(signature, TARGET).sIsNotZero).toBe(true);
    }
    expect(evaluateSignature(join(littleEndian(1n), new Uint8Array(32)), TARGET).sIsNotZero).toBe(false);
  });

  it('names the first thing that went wrong in plain words', () => {
    const explain = (signature: Uint8Array, target = TARGET): string => {
      const { title, detail } = explainSignature(evaluateSignature(signature, target), signature, target);
      return `${title}: ${detail}`;
    };
    expect(explain(answer('R fits S'))).toBe(
      `ZIP215 mode accepted, strict mode rejected: ZIP215 mode accepted your 64 bytes as a signature on "${fixture.message}". Strict mode rejected the same bytes, because the public key has small order.`,
    );
    expect(explain(answer('S with L added'))).toMatch(/^ZIP215 mode rejected this signature: The second half, S, is too large/);
    expect(explain(answer('64 bytes 0xff'))).toContain('S, is too large');
    // S = L is the first number that is too large.
    const { ORDER: L } = ed25519.Point.Fn;
    expect(explain(join(new Uint8Array(32), littleEndian(L)))).toContain('S, is too large');
    // p + 1 is another way to write y = 1, the zero point. ZIP215 mode reads it, so R is a point.
    const zeroPoint = littleEndian(ed25519.Point.Fp.ORDER + 1n);
    expect(explain(join(zeroPoint, littleEndian(1n)))).toContain('R does not fit S');
    expect(explain(answer('R is not a point'))).toBe('ZIP215 mode rejected this signature: The first half, R, is not a point on the curve.');
    expect(explain(answer('R does not fit S'))).toMatch(/^ZIP215 mode rejected this signature: R does not fit S/);
    expect(explain(answer('64 zero bytes'))).toMatch(/^Accepted, but S is 0: .*even 64 zero bytes are accepted/);
    expect(explain(fromHex(fixture.normal_key.signature), NORMAL)).toBe(
      'Both modes accepted this signature: Strict mode has to reject the same 64 bytes.',
    );
  });

  it('stops the game on a wrong return type or length', () => {
    const game = createSmallOrderChallenge({ target: TARGET });
    const good = answer('R fits S');
    expect(game.parseResult(good)).toBe(good);
    for (const wrong of [null, 7, '', toHex(good), [...good], { message: good.slice(0, 32), tag: good.slice(32) }]) {
      expect(() => game.parseResult(wrong)).toThrow(/one bytes value of 64 bytes: R \+ S/);
    }
    for (const length of [0, 32, 63, 65]) {
      expect(() => game.parseResult(new Uint8Array(length))).toThrow(`but it returned ${length}.`);
    }
  });

  it('stops the game on a wrong argument', async () => {
    const start = (): StudentGame<Uint8Array> => createSmallOrderChallenge({ target: TARGET });
    for (const wrong of ['message', null, [1], new Uint8Array(0)]) {
      await expect(start().oracles.info(wrong)).rejects.toThrow(/nothing between the parentheses/);
    }
    for (const wrong of [[], 5, '5', new Uint8Array(31), new Uint8Array(33), Array(32).fill(1), [littleEndian(1n), 1]]) {
      await expect(start().oracles.multiply_base(wrong)).rejects.toThrow(/one bytes value of exactly 32 bytes/);
    }
    const order = ed25519.Point.Fn.ORDER;
    for (const tooLarge of [order, order + 1n, 2n ** 256n - 1n]) {
      await expect(start().oracles.multiply_base(littleEndian(tooLarge))).rejects.toThrow(/S is too large/);
    }
    const ended = start();
    await expect(ended.oracles.info('message')).rejects.toThrow();
    await expect(ended.oracles.info([])).rejects.toThrow(/ended/);
    await expect(ended.finish(answer('R fits S'))).rejects.toThrow(/ended/);
  });

  it('stops the game after too many calls', async () => {
    const busy = createSmallOrderChallenge({ target: TARGET });
    for (let call = 0; call < INFO_LIMIT; call += 1) await busy.oracles.info([]);
    await expect(busy.oracles.info([])).rejects.toThrow(/at most 8 calls/);
    const greedy = createSmallOrderChallenge({ target: TARGET });
    for (let call = 0; call < MULTIPLY_LIMIT; call += 1) await greedy.oracles.multiply_base(littleEndian(1n));
    await expect(greedy.oracles.multiply_base(littleEndian(1n))).rejects.toThrow(/Over budget: this game allows 8 oracle calls/);
  });

  it('records the message, the key, both halves and both decisions', async () => {
    const play = async (signature: Uint8Array, target: Target): Promise<unknown> => {
      const game = createSmallOrderChallenge({ target });
      return (await game.finish(game.parseResult(signature))).record;
    };
    const won = answer('R fits S');
    expect(await play(won, TARGET)).toEqual({
      message: fixture.message,
      public_key: fixture.public_key,
      returned_r: toHex(won).slice(0, 64),
      returned_s: toHex(won).slice(64),
      zip215_mode: 'accept',
      strict_mode: 'reject',
      s_is_not_zero: true,
      normal_key_zip215_mode: 'reject',
    });
    expect(await play(answer('64 zero bytes'), TARGET)).toMatchObject({ zip215_mode: 'accept', s_is_not_zero: false });
    expect(await play(answer('R does not fit S'), TARGET)).toMatchObject({ zip215_mode: 'reject' });
    expect(await play(fromHex(fixture.normal_key.signature), NORMAL)).toMatchObject({ strict_mode: 'accept' });
  });
});
