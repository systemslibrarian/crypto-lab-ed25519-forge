import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import solution from '../python/solutions/small_order.py?raw';
import starter from '../python/starters/small_order.py?raw';
import { INFO_LIMIT, MULTIPLY_LIMIT } from './challenge/limits';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function forge() { return new Uint8Array(64); }';

const API_HINT =
  'def forge(oracle) -> bytes. oracle.info() returns a dictionary with "message" (text), "public_key" (32 bytes) and "small_order_points" (a list of eight encodings, 32 bytes each). oracle.multiply_base(S) takes S as 32 bytes, lowest byte first, and returns the point S·B as 32 bytes. Return exactly 64 bytes: R + S.';

/** These replace the lines of the shared quick reference that do not fit this lab. */
const RETURN_SHAPE =
  'In this lab, <code>forge(oracle)</code> returns one bytes value: <code>return R + S</code>. R and S are 32 bytes each, and <code>+</code> joins them.';
const NUMBERS =
  'In a signature, the lowest byte of a number comes first: <code>(7).to_bytes(32, "little")</code> writes the number 7 as 32 bytes, and <code>int.from_bytes(S, "little")</code> reads it back. Compare bytes with <code>==</code>, never <code>is</code>.';

export const smallOrder: StudentExercise<Uint8Array> = {
  id: 'ed25519-small-order',
  label: 'Sign for a small-order public key',
  description:
    'You receive a new message and a public key A of small order. Make a signature for them that ZIP215 mode accepts.',
  inputHint:
    'Return the signature as one bytes value of exactly 64 bytes. The first 32 bytes are R, a point. The last 32 bytes are S, a number with its lowest byte first.',
  apiHint: API_HINT,
  metric: {
    kind: 'forgery',
    explanation:
      'Success is the share of fresh games you won. A game counts as won only when ZIP215 mode accepts your 64 bytes, S is not 0, and strict mode rejects the same bytes. The result is about public keys of small order, which this game makes on purpose. It says nothing about the key of a person who generated it in the normal way.',
  },
  card: {
    construction:
      'Both modes of this lab check that 8 · (R + k·A − S·B) is the zero point. A is the public key, B is the base point, and k is a number computed from R, A and the message with SHA-512. Strict mode has extra rules. One of them rejects every public key of small order. This rule comes from the library that this lab uses, not from RFC 8032.',
    game:
      'You receive the message, the key A and the list of all eight small-order points. You choose S, a number from 1 to 2²⁵², and you find an R that makes ZIP215 mode accept. S = 0 does not count, because then even 64 zero bytes are accepted.',
    budget: `You may call oracle.info() up to ${INFO_LIMIT} times and oracle.multiply_base(S) up to ${MULTIPLY_LIMIT} times in each game. You get one answer per game.`,
    predict:
      'Before you run anything, decide which parts of the check still matter when 8 · A is the zero point. Does the message matter?',
    notes: ['One of the small-order points is written as 32 zero bytes. That is a real point on the curve and not an error.'],
    links: [
      { href: 'https://doi.org/10.17487/RFC8032', label: 'RFC 8032, section 5.1.7: how a signature is checked' },
      { href: 'https://doi.org/10.1007/978-3-030-64357-7_4', label: 'Taming the Many EdDSAs (2020): why programs can disagree about the same signature' },
    ],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: solution,
    title: 'Choose S first, then use R = S·B',
    prediction: 'Every fresh game is won: 100% success.',
    explanation:
      'A has small order, so 8 · k · A is the zero point for every number k. The key and the message drop out of the check, and only 8 · (R − S·B) is left. The program chooses S and asks for the point S·B. With R = S·B the rest is the zero point too, so ZIP215 mode accepts. No private key is used, and the same 64 bytes are accepted for every other message. Strict mode rejects because it looks at the public key first and accepts no key of small order. For a normal public key, 8 · k · A is not the zero point, and this method fails.',
  },
  // The curve library is loaded when the first game starts, not with the page.
  createGame: async () => (await import('./challenge/small-order')).createSmallOrderChallenge(),
};

export function mountEd25519Challenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [smallOrder],
    kind: 'Forge',
    level: 'Beginner',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Make a signature for a small-order public key that ZIP215 mode accepts and strict mode rejects.',
    intro:
      'The tab "Pitfalls & ZIP215" tests such a key for you. Now you make the signature yourself in Python. Eight points on this curve have small order: multiply any of them by 8 and you get the zero point, the point that changes nothing when you add it. Nobody who generates a key in the normal way gets such a public key, so the game picks one on purpose, as a dishonest signer could.',
    rules:
      'Every game has a new message and picks one of seven small-order public keys. You win a game when three things are true: ZIP215 mode accepts your 64 bytes, S is not 0, and strict mode rejects the same 64 bytes. An exception, a wrong return type or a timeout stops the run as an error. It is never counted as a win.',
    runtimeHint:
      'Every game starts your program again from the beginning, with a new message and a new choice of the key. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint:
      'This shows what the two modes decided and which calls your program made. When ZIP215 mode accepts, it also shows what that mode decides about the same 64 bytes under a normal public key. The exported file also holds the R and S that your program returned.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Write down which parts of 8 · (R + k·A − S·B) are left when 8 · A is the zero point.',
        'Run the starter without changing it. ZIP215 mode rejects its answer. Explain why R does not fit S.',
        'Make a program that wins with one fixed S, and let it print the message, R and S. Press "Step one" two times and compare what it prints. What do you see?',
        'Change your program so that S is 0 and R is 32 zero bytes. Explain why ZIP215 mode accepts, and why the game does not count it.',
        'Run your winning program again and read what happened to the same 64 bytes under a normal public key. Explain the difference with the term 8 · k · A.',
        'A dishonest signer uses a public key of small order to sign a contract. Explain why this signature does not show which text was signed.',
      ],
      handIn: 'Hand in your program, the exported results, and one sentence that says which rule of strict mode stops your signature.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'ed25519-forge-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'ed25519-forge-challenge.json',
    onMount: (mounted) => {
      for (const item of mounted.querySelectorAll('#student-python-reference li')) {
        const text = item.textContent ?? '';
        if (text.startsWith('Return shapes')) item.innerHTML = RETURN_SHAPE;
        else if (text.startsWith('Compare bytes')) item.innerHTML = NUMBERS;
      }
      // The printed text and the section around it share one name. Give the inner box its own.
      const printed = mounted.querySelector('#student-output');
      printed?.removeAttribute('aria-labelledby');
      printed?.setAttribute('aria-label', 'Printed text');
    },
  });
}
