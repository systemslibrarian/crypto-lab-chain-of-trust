import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import crossSignedChainSolution from '../python/solutions/cross_signed_chain.py?raw';
import crossSignedChainStarter from '../python/starters/cross_signed_chain.py?raw';
import {
  INFO_LIMIT,
  ISSUING_CERTIFICATES,
  PILE_SIZE,
  REGIONAL_CERTIFICATES,
  createCrossSignedChainChallenge,
} from './challenge/cross-signed-chain';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return []; }';

const API_HINT =
  'def build_input(oracle) -> list[str]. Call oracle.info() with nothing between the parentheses. It returns a dictionary with "today", "host", "leaf" (an id), "trust_store" (a list with the id of the trusted root) and "certificates" (a list of dictionaries). Each certificate has "id", "subject", "issuer", "key_id", "issuer_key_id", "not_before", "not_after", "is_ca" and "name_constraint".';

/** The shared quick reference says that build_input() returns bytes. Here it returns a list of ids. */
const QUICK_REFERENCE =
  'In this lab, <code>build_input(oracle)</code> returns a list of ids, for example <code>return ["cert-01ab", "cert-23cd"]</code>. <code>info["host"]</code> reads one entry of a dictionary, and <code>chain + [cert]</code> makes a new list that is one longer.';

export const crossSignedChain: StudentExercise<readonly string[]> = {
  id: 'cross-signed-chain',
  label: 'Find the one good chain',
  description:
    `You receive a shuffled pile of ${PILE_SIZE} certificates. Several of them carry the same name and the same key. Find the one chain that leads from the leaf to the trusted root and passes every check.`,
  inputHint:
    'Return a list of ids. The leaf comes first, then the certificate of the CA that signed it, and so on. The trusted root comes last.',
  apiHint: API_HINT,
  metric: {
    kind: 'build',
    explanation:
      'Success is the share of fresh games you won. A game counts as won only when this lab’s validator accepts the exact list of certificates that you returned. The result is about the small piles in this lab. It does not measure a real browser or a real library.',
  },
  card: {
    construction:
      'A certificate names a subject (who it is for) and an issuer (who signed it). A cross-signed CA has one name and one key, but several certificates. Each of these certificates can lead to a different place.',
    game:
      `You receive ${PILE_SIZE} certificates as plain fields, the host (the name of the website), today’s date and the id of the trusted root. Return the ids of one chain. The lab’s validator checks the real certificates behind these ids.`,
    budget: `Reading the pile is free, and you may do it up to ${INFO_LIMIT} times. You get one answer per game.`,
    predict:
      `${ISSUING_CERTIFICATES} certificates carry the name of the CA that signed the leaf, and one of them is right. One step higher, ${REGIONAL_CERTIFICATES} certificates share a name, and again one is right. A program picks at random at both steps. How often does it win?`,
    notes: [
      '"key_id" is a short name for the key of the subject, and "issuer_key_id" is a short name for the key of the issuer. "is_ca" is the CA flag. Only a certificate with the value True may sign other certificates.',
      '"name_constraint" is None (no limit), or a name such as "campus.test". Then the CA may only be used for campus.test and for names that end in .campus.test. A constraint that covers the host does no harm.',
      'Hint: run both builders in “1 · Building a path ≠ validating it”, and compare what they do after the validator says no. Your program stays here while you look.',
    ],
    links: [
      { href: 'https://doi.org/10.17487/RFC4158', label: 'RFC 4158 (2005): Certification Path Building, section 5.1 on dead ends' },
      { href: 'https://doi.org/10.17487/RFC5280', label: 'RFC 5280 (2008): X.509 certificates, section 6.1 on validation' },
    ],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: crossSignedChainStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: crossSignedChainSolution,
    title: 'Check each certificate, and go back at a dead end',
    prediction: 'Every fresh game is won: 100% success.',
    explanation:
      'The program starts at the leaf and does two things. It leaves out every certificate that is out of date, has no CA flag or may not be used for this host. And when a branch ends at the root that is not trusted, it goes back and tries the next certificate with the same name. When you start at the leaf, one part alone is not enough. A program that takes the first certificate that passes the checks and never goes back wins about 19% of the games. A program that goes back but checks nothing else wins about 3%. A random choice at both steps wins 1 game in 15, about 7%. The naive builder of this lab takes the first certificate that fits, so it wins no game here. The backtracking builder finds the same chain as this program. There is also a second good way: start at the trusted root and work down to the leaf. In these piles that way has no dead end, so the checks alone are enough. When a root stands above many CAs, most of them do not lead to your leaf. Then a program that works down must go back too.',
  },
  createGame: () => createCrossSignedChainChallenge(),
};

export function mountChainOfTrustChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [crossSignedChain],
    kind: 'Build',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Build the one chain of certificates that leads from the leaf to the trusted root and that this lab’s validator accepts.',
    intro:
      'The certificate of a website is called the leaf. A browser accepts it only when a chain of certificates leads from the leaf to a root that it already trusts. A CA (certificate authority) signs certificates, and a cross-signed CA has several certificates for the same name and the same key. Exhibit 1 shows two builders that search for a chain. Here you write your own builder in Python, and you measure how often it finds a chain that the validator accepts.',
    rules:
      'Every game makes new keys, new certificates, new names and a new order. You win when your list starts with the leaf, names no certificate twice, and the validator of this lab accepts it: it ends at the trusted root, each certificate is signed by the next one, today is within the dates of every certificate, every CA has the CA flag, and the host is inside every name constraint. Several certificates carry the name of the CA that signed the leaf. The first of them in the pile is always a wrong turn, as in exhibit 1: no accepted chain goes through it. An exception, a wrong return type or a timeout stops the run as an error. It is never counted as a win.',
    runtimeHint:
      'Every game starts your program again from the beginning, with a new pile. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint:
      'This shows the pile that your program received and what the validator said about your chain.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Write down how often a program wins if it picks at random at both steps. Then run the starter without changing it, and read why it loses.',
        'Always take the first certificate that fits, up to a root. This is the naive builder. Press “Step one” several times to play one game at a time. Read why each game is lost, and make a list of the wrong turns.',
        'Add one check for each wrong turn that you can see on a certificate itself. Run 20 games and write down the success rate.',
        'If your program starts at the leaf, it still loses games. Find a branch where every certificate looks right, but the root at its end is not trusted. Change your program so that it goes back and tries another certificate.',
        'Explain why a good signature did not help you to choose between certificates with the same name and the same key. Extra question: a second program starts at the trusted root and works down to the leaf. Why are the checks alone enough for it in these piles?',
      ],
      handIn: 'Hand in your program, the exported results and one sentence that says why a good signature did not help.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'chain-of-trust-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'chain-of-trust-challenge.json',
    onMount: (mounted) => {
      for (const item of mounted.querySelectorAll('#student-python-reference li')) {
        const text = item.textContent ?? '';
        if (text.includes('serialized bytes')) item.innerHTML = QUICK_REFERENCE;
        else if (text.includes('byte format on the card')) item.remove();
      }
      // The shared panel gives the box with the printed text the same name as the section around
      // it. A screen reader would list two equal regions, so the box gets a name of its own.
      const printed = mounted.querySelector('#student-output');
      printed?.removeAttribute('aria-labelledby');
      printed?.setAttribute('aria-label', 'Printed text');
    },
  });
}
