/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/small-order.ts';
export const testFile = 'src/challenge/small-order.test.ts';
const limitsFile = 'src/challenge/limits.ts';

const contract = 'pins the limits and gives out the message, the key and the eight small-order points';
const multiples = 'multiplies the base point as RFC 8032 section 7.1 requires';
const vectors = 'judges the computed answers and the published vectors as the fixture requires';
const fresh = 'is won in every fresh game by R = S·B, and never by an R that does not fit S';
const everyKey = 'accepts the same bytes for every message and every small-order key, but not for a normal key';
const noIdea = 'never gives a win to an answer without the idea';
const newGame = 'writes a new message for every game and uses all seven small-order keys';
const conditions = 'needs a ZIP215 yes, an S that is not 0 and a strict no, each on its own';
const words = 'names the first thing that went wrong in plain words';
const returned = 'stops the game on a wrong return type or length';
const argument = 'stops the game on a wrong argument';
const calls = 'stops the game after too many calls';
const record = 'records the message, the key, both halves and both decisions';

const WIN = 'won: zip215Accepts && sIsNotZero && strictRejects }';

export const mutations = [
  // The win conditions, each removed or changed on its own.
  { name: 'ZIP215 mode is not asked', owner: conditions,
    before: 'const zip215Accepts = verifySignature(message, signature, publicKey);',
    after: 'const zip215Accepts = verifySignature(message, signature, publicKey) || true;' },
  { name: 'ZIP215 acceptance is dropped from the win', owner: noIdea,
    before: WIN, after: 'won: sIsNotZero && strictRejects }' },
  { name: 'S = 0 is dropped from the win', owner: noIdea,
    before: WIN, after: 'won: zip215Accepts && strictRejects }' },
  { name: 'the strict rejection is dropped from the win', owner: conditions,
    before: WIN, after: 'won: zip215Accepts && sIsNotZero }' },
  { name: 'only the lowest byte of S is looked at', owner: conditions,
    before: 'signature.subarray(HALF).some((byte) => byte !== 0)',
    after: 'signature.subarray(HALF, HALF + 1).some((byte) => byte !== 0)' },
  { name: 'R counts as part of S', owner: conditions,
    before: 'signature.subarray(HALF).some((byte) => byte !== 0)',
    after: 'signature.some((byte) => byte !== 0)' },
  { name: 'strict mode runs with the rules of ZIP215', owner: vectors,
    before: '{ zip215: false }', after: '{ zip215: true }' },
  { name: 'the strict rejection is always assumed', owner: conditions,
    before: 'const strictRejects = !ed25519', after: 'const strictRejects = true || !ed25519' },
  { name: 'the message is ignored by ZIP215 mode', owner: conditions,
    before: 'verifySignature(message, signature, publicKey)',
    after: "verifySignature('', signature, publicKey)" },
  { name: 'a small-order key is always used in place of the given key', owner: everyKey,
    before: 'const { message, publicKey } = target;',
    after: 'const { message } = target; const publicKey = smallOrderPoints()[1];' },

  { name: 'the message is ignored by strict mode', owner: conditions,
    before: 'new TextEncoder().encode(message)', after: "new TextEncoder().encode('')" },
  { name: 'the game does not use the decision', owner: fresh,
    before: 'won: result.won,', after: 'won: true,' },

  // What is new in every game.
  { name: 'the key is always the same', owner: newGame,
    before: 'publicKey: smallOrderPoints()[index],', after: 'publicKey: smallOrderPoints()[index && 1],' },
  { name: 'the zero point can be the key', owner: newGame,
    before: 'let index = 0;\n  while (index === 0) index =', after: 'let index = 0;\n  index =' },
  { name: 'some keys are never used', owner: newGame,
    before: 'crypto.getRandomValues(new Uint8Array(1))[0] & 7;', after: 'crypto.getRandomValues(new Uint8Array(1))[0] & 3;' },
  { name: 'the user in the message is always the same', owner: newGame,
    before: 'hexString(random.subarray(2))', after: "'0a1b2c3d'" },
  { name: 'the amount in the message is always the same', owner: newGame,
    before: 'const amount = 2 + random[0] + 256 * random[1];', after: 'const amount = 25;' },

  // What info() gives out.
  { name: 'info() gives out another message', owner: contract,
    before: 'message: target.message,\n            public_key', after: "message: 'Pay 1 coin',\n            public_key" },
  { name: 'info() gives out another key', owner: contract,
    before: 'public_key: target.publicKey,', after: 'public_key: smallOrderPoints()[0],' },
  { name: 'info() leaves one small-order point out', owner: contract,
    before: 'small_order_points: smallOrderPoints(),', after: 'small_order_points: smallOrderPoints().slice(1),' },
  { name: 'info() accepts any argument', owner: argument,
    before: 'if (!Array.isArray(argument) || argument.length > 0) {', after: 'if (false) {' },
  { name: 'info() accepts a list with something in it', owner: argument,
    before: 'if (!Array.isArray(argument) || argument.length > 0) {', after: 'if (!Array.isArray(argument)) {' },

  // How the bytes are read.
  { name: 'the highest byte of S comes first', owner: multiples,
    before: 'bytes.reduceRight(', after: 'bytes.reduce(' },
  { name: 'multiply_base accepts another length', owner: argument,
    before: 'if (!(raw instanceof Uint8Array) || raw.length !== HALF) {', after: 'if (!(raw instanceof Uint8Array)) {' },
  { name: 'multiply_base accepts another type', owner: argument,
    before: 'if (!(raw instanceof Uint8Array) || raw.length !== HALF) {', after: 'if ((raw as Uint8Array).length !== HALF) {' },
  { name: 'multiply_base accepts S = L', owner: argument,
    before: 'if (scalar >= ed25519.Point.Fn.ORDER) {', after: 'if (scalar > ed25519.Point.Fn.ORDER) {' },
  { name: 'multiply_base starts from another point', owner: multiples,
    before: 'ed25519.Point.BASE.multiplyUnsafe(', after: 'ed25519.Point.BASE.double().multiplyUnsafe(' },
  { name: 'an answer of another type is read', owner: returned,
    before: 'if (!(raw instanceof Uint8Array)) {\n    throw new Error(\'forge', after: 'if (raw === null) {\n    throw new Error(\'forge' },
  { name: 'an answer may be longer', owner: returned,
    before: 'if (raw.length !== SIGNATURE_LENGTH) {', after: 'if (raw.length < SIGNATURE_LENGTH) {' },
  { name: 'an answer may be shorter', owner: returned,
    before: 'if (raw.length !== SIGNATURE_LENGTH) {', after: 'if (raw.length > SIGNATURE_LENGTH) {' },

  // The limits.
  { name: 'more info() calls', owner: contract, file: limitsFile,
    before: 'INFO_LIMIT = 8;', after: 'INFO_LIMIT = 9;' },
  { name: 'more multiply_base() calls', owner: contract, file: limitsFile,
    before: 'MULTIPLY_LIMIT = 8;', after: 'MULTIPLY_LIMIT = 9;' },
  { name: 'the info() limit is not connected', owner: calls,
    before: 'publicLimit: INFO_LIMIT,', after: 'publicLimit: 1000,' },
  { name: 'the multiply_base() limit is not connected', owner: calls,
    before: 'budget: MULTIPLY_LIMIT,', after: 'budget: 1000,' },
  { name: 'multiply_base() is free', owner: calls,
    before: 'counted: true,', after: 'counted: false,' },
  { name: 'info() uses the budget', owner: calls,
    before: 'counted: false,', after: 'counted: true,' },

  // What the student reads after a game.
  { name: 'S that is too large is not named', owner: words,
    before: 'if (readNumber(signature.subarray(HALF)) >= ed25519.Point.Fn.ORDER) {', after: 'if (false) {' },
  { name: 'S = L is not called too large', owner: words,
    before: 'if (readNumber(signature.subarray(HALF)) >= ed25519.Point.Fn.ORDER) {', after: 'if (readNumber(signature.subarray(HALF)) > ed25519.Point.Fn.ORDER) {' },
  { name: 'a second way to write a point is called no point', owner: words,
    before: 'ed25519.Point.fromBytes(signature.subarray(0, HALF), true);', after: 'ed25519.Point.fromBytes(signature.subarray(0, HALF), false);' },
  { name: 'an R that is not a point is not named', owner: words,
    before: "return 'The first half, R, is not a point on the curve.';", after: '' },
  { name: 'S = 0 is not named', owner: words,
    before: 'if (!result.sIsNotZero) {', after: 'if (false) {' },
  { name: 'the acceptance by strict mode is not named', owner: words,
    before: 'if (!result.strictRejects) {', after: 'if (false) {' },
  { name: 'the loss text of ZIP215 mode is missing', owner: fresh,
    before: 'if (!result.zip215Accepts) {', after: 'if (false) {' },
  { name: 'the record swaps the halves', owner: record,
    before: 'returned_r: hexString(signature.subarray(0, HALF)),', after: 'returned_r: hexString(signature.subarray(HALF)),' },
  { name: 'the record shows R in place of S', owner: record,
    before: 'returned_s: hexString(signature.subarray(HALF)),', after: 'returned_s: hexString(signature.subarray(0, HALF)),' },
  { name: 'the record is wrong about S = 0', owner: record,
    before: 's_is_not_zero: result.sIsNotZero,', after: 's_is_not_zero: !result.sIsNotZero,' },
  { name: 'the record shows the wrong ZIP215 decision', owner: record,
    before: "result.zip215Accepts ? 'accept' : 'reject'", after: "result.zip215Accepts ? 'reject' : 'accept'" },
  { name: 'the record shows the wrong strict decision', owner: record,
    before: "result.strictRejects ? 'reject' : 'accept'", after: "result.strictRejects ? 'accept' : 'reject'" },
];
