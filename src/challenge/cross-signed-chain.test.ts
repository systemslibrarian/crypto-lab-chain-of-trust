import { readFileSync } from 'node:fs';
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';
import { beforeAll, describe, expect, it, vi } from 'vitest';

import { bytesToHex } from '../pki/hex';
import { parsePemCertificates } from '../pki/pem';
import type { LabCert } from '../pki/types';
import { subjectCn, validatePath } from '../pki/validate';
import * as x509 from '../pki/x509';
import {
  INFO_LIMIT,
  ISSUING_CERTIFICATES,
  MAX_IDS,
  MAX_ID_LENGTH,
  PILE_SIZE,
  REGIONAL_CERTIFICATES,
  createCrossSignedChainChallenge,
  describeCertificate,
  describePile,
  drawPile,
  evaluateChain,
  explainChain,
  runLabBuilders,
  type CertificatePile,
} from './cross-signed-chain';

interface Fields {
  readonly id: string;
  readonly subject: string;
  readonly issuer: string;
  readonly key_id: string;
  readonly issuer_key_id: string;
  readonly not_before: string;
  readonly not_after: string;
  readonly is_ca: boolean;
  readonly name_constraint: string | null;
}

interface Info {
  readonly today: string;
  readonly host: string;
  readonly leaf: string;
  readonly trust_store: readonly string[];
  readonly certificates: readonly Fields[];
}

/** One pile made with Python cryptography. Its verdicts come from openssl verify. */
const fixture = JSON.parse(
  readFileSync(new URL('../../python/fixtures/cross-signed-chain.json', import.meta.url), 'utf8'),
) as Info & {
  readonly pem: Readonly<Record<string, readonly string[]>>;
  readonly answers: readonly {
    readonly note: string;
    readonly answer: readonly string[];
    readonly accepted: boolean;
    readonly first_problem: string | null;
    readonly openssl: string | null;
  }[];
};

function fixturePile(): CertificatePile {
  const certificates = fixture.certificates.map(({ id }): LabCert => ({
    ...parsePemCertificates(fixture.pem[id]!.join('\n'), id)[0]!,
    id,
    nickname: id,
  }));
  const find = (id: string): LabCert => certificates.find((item) => item.id === id)!;
  return {
    at: new Date(`${fixture.today}T12:00:00Z`),
    host: fixture.host,
    leaf: find(fixture.leaf),
    trustStore: fixture.trust_store.map(find),
    certificates,
  };
}

const answerFor = (note: string): readonly string[] => {
  const found = fixture.answers.find((entry) => entry.note === note);
  if (!found) throw new Error(`The fixture has no answer "${note}".`);
  return found.answer;
};

const infoOf = (pile: CertificatePile): Info => describePile(pile) as unknown as Info;
const covers = (area: string | null, host: string): boolean => area === null || host === area || host.endsWith(`.${area}`);
const problemWith = (cert: Fields, info: Info): string | null => {
  if (info.today < cert.not_before || info.today > cert.not_after) return 'validity';
  if (!cert.is_ca) return 'basic-constraints';
  return covers(cert.name_constraint, info.host) ? null : 'name-constraints';
};
const above = (cert: Fields, info: Info): Fields[] =>
  info.certificates.filter((item) => item.id !== cert.id && item.subject === cert.issuer && item.key_id === cert.issuer_key_id);
const byId = (info: Info, id: string): Fields => info.certificates.find((item) => item.id === id)!;

/** The worked solution: check each certificate, and go back when a branch ends. */
function search(info: Info, path: readonly Fields[] = [byId(info, info.leaf)]): string[] | null {
  const top = path.at(-1)!;
  if (info.trust_store.includes(top.id)) return path.map((cert) => cert.id);
  for (const cert of above(top, info)) {
    if (problemWith(cert, info)) continue;
    const found = search(info, [...path, cert]);
    if (found) return found;
  }
  return null;
}

/** The other direction: from the trusted root down to the leaf, with the checks, and never back. */
function downFromTheRoot(info: Info): string[] {
  const path = [byId(info, info.trust_store[0]!)];
  while (path[0]!.id !== info.leaf) {
    const below = info.certificates.find((cert) =>
      !path.includes(cert) && above(cert, info).includes(path[0]!) && (cert.id === info.leaf || problemWith(cert, info) === null));
    if (!below) break;
    path.unshift(below);
  }
  return path.map((cert) => cert.id);
}

/** The control: the first certificate with the right name, every time, with no check and no way back. */
function firstMatch(info: Info): string[] {
  const path = [byId(info, info.leaf)];
  for (let next = above(path[0]!, info)[0]; next; next = above(next, info)[0]) path.push(next);
  return path.map((cert) => cert.id);
}

/** Every chain that runs from the leaf to a root by name and key. */
function everyChain(info: Info, path: readonly Fields[] = [byId(info, info.leaf)]): string[][] {
  const next = above(path.at(-1)!, info);
  return next.length === 0 ? [path.map((cert) => cert.id)] : next.flatMap((cert) => everyChain(info, [...path, cert]));
}

/** Real keys and signatures take time on a busy machine, so these tests may take a minute. */
const SLOW = { timeout: 60_000 };

type Game = StudentGame<readonly string[]>;
const open = (pile?: CertificatePile): Promise<Game> => createCrossSignedChainChallenge(pile ? { pile } : {});
const readInfo = async (game: Game, argument: unknown = []): Promise<Info> => (await game.oracles['info']!(argument)) as unknown as Info;
const submit = (game: Game, answer: unknown) => game.finish(game.parseResult(answer));

let pile: CertificatePile;
let info: Info;
/** Forty fresh piles for the claims about every game. */
let many: { readonly pile: CertificatePile; readonly info: Info }[];
beforeAll(async () => {
  pile = fixturePile();
  info = infoOf(pile);
  many = await Promise.all(Array.from({ length: 40 }, async () => {
    const fresh = await drawPile();
    return { pile: fresh, info: infoOf(fresh) };
  }));
}, 60_000);

describe('the game that the page describes', SLOW, () => {
  it('keeps the published numbers', async () => {
    expect([INFO_LIMIT, PILE_SIZE, ISSUING_CERTIFICATES, REGIONAL_CERTIFICATES, MAX_IDS, MAX_ID_LENGTH]).toEqual([8, 12, 5, 3, 32, 32]);
    for (const game of many) {
      const leaf = byId(game.info, game.info.leaf);
      expect(game.info.certificates).toHaveLength(PILE_SIZE);
      expect(new Set(game.info.certificates.map((cert) => cert.id)).size).toBe(PILE_SIZE);
      expect(above(leaf, game.info)).toHaveLength(ISSUING_CERTIFICATES);
      const good = byId(game.info, search(game.info)![1]!);
      expect(above(good, game.info)).toHaveLength(REGIONAL_CERTIFICATES);
    }
  });

  it('info() gives exactly the fields that the page names, and never says which chain is right', async () => {
    const seen = await readInfo(await open(pile));
    expect(Object.keys(seen)).toEqual(['today', 'host', 'leaf', 'trust_store', 'certificates']);
    for (const cert of seen.certificates) {
      expect(Object.keys(cert)).toEqual(['id', 'subject', 'issuer', 'key_id', 'issuer_key_id', 'not_before', 'not_after', 'is_ca', 'name_constraint']);
    }
    expect(seen.trust_store).toHaveLength(1);
    // The id is random, so it says nothing about the part that a certificate plays.
    for (const cert of many.flatMap((game) => game.info.certificates)) expect(cert.id).toMatch(/^cert-[0-9a-f]{4}$/);
  });

  it('checks the chain at noon today, for the host in the leaf certificate', async () => {
    for (const game of many) {
      expect(game.pile.at.getUTCHours()).toBe(12);
      expect(game.info.today).toBe(game.pile.at.toISOString().slice(0, 10));
      expect(Math.abs(game.pile.at.getTime() - Date.now())).toBeLessThan(2 * 24 * 60 * 60 * 1000);
      expect(byId(game.info, game.info.leaf).subject).toBe(game.info.host);
    }
    const fixed = await drawPile(new Date('2030-02-28T23:59:59Z'));
    expect(infoOf(fixed).today).toBe('2030-02-28');
  });
});

describe('the fixture from other tools', SLOW, () => {
  it('has a source and covers every rule', () => {
    const { computed_with } = fixture as unknown as { computed_with: string };
    expect(computed_with).toMatch(/OpenSSL/);
    expect(new Set(fixture.answers.map((entry) => entry.first_problem))).toEqual(new Set([
      null, 'unknown', 'repeat', 'start', 'trust-anchor', 'signature', 'validity', 'basic-constraints', 'name-constraints',
    ]));
  });

  it('gives the same plain fields for every certificate', () => {
    expect(info).toEqual({
      today: fixture.today,
      host: fixture.host,
      leaf: fixture.leaf,
      trust_store: fixture.trust_store,
      certificates: fixture.certificates,
    });
  });

  it('gives the same verdict and the same first problem for every answer', async () => {
    for (const entry of fixture.answers) {
      const result = await evaluateChain(entry.answer, pile);
      const first = result.unknownId !== null ? 'unknown'
        : result.repeatedId !== null ? 'repeat'
          : !result.startsWithLeaf ? 'start'
            : result.validation!.failures[0]?.id ?? null;
      expect([entry.note, result.won, first]).toEqual([entry.note, entry.accepted, entry.first_problem]);
    }
  });
});

describe('who wins', SLOW, () => {
  it('checks and going back win every fresh game', async () => {
    for (let number = 0; number < 10; number += 1) {
      const game = await open();
      const result = await submit(game, search(await readInfo(game)));
      expect(result.won, result.detail).toBe(true);
      expect(result.title).toBe('The validator accepts your chain');
    }
  });

  it('the naive way, always the first match, never wins', async () => {
    for (const game of many) {
      expect((await evaluateChain(firstMatch(game.info), game.pile)).won).toBe(false);
    }
  });

  it('from the trusted root down, the checks alone find the chain, as the page says', async () => {
    for (const game of many) {
      expect((await evaluateChain(downFromTheRoot(game.info), game.pile)).won).toBe(true);
    }
  });

  it('exactly one of the 13 chains to a root is accepted', async () => {
    for (const game of many.slice(0, 8)) {
      const chains = everyChain(game.info);
      expect(chains).toHaveLength(13);
      expect(new Set(chains.map((chain) => chain.length))).toEqual(new Set([4]));
      const accepted = [];
      for (const chain of chains) if ((await evaluateChain(chain, game.pile)).won) accepted.push(chain);
      expect(accepted).toEqual([search(game.info)]);
    }
  });

  it('answers without the idea do not win', async () => {
    const all = info.certificates.map((cert) => cert.id);
    const good = answerFor('the one good chain');
    for (const answer of [all, [info.leaf], [...info.trust_store], [info.leaf, ...info.trust_store], [...good].reverse(), good.slice(0, 3), good.map((id) => id.toUpperCase())]) {
      expect((await evaluateChain(answer, pile)).won, answer.join(' ')).toBe(false);
    }
  });

  it('the lab’s naive builder fails and its backtracking builder finds the same chain', async () => {
    for (const game of many.slice(0, 8)) {
      expect(await runLabBuilders(game.pile)).toEqual({ naive: null, backtracking: search(game.info) });
    }
  });
});

describe('the wrong turns in every fresh pile', SLOW, () => {
  it('each wrong turn fails in the validator for its own reason only', async () => {
    for (const game of many.slice(0, 12)) {
      const [leaf, issuing, regional, root] = search(game.info)! as [string, string, string, string];
      const checked = async (chain: readonly string[]) =>
        (await evaluateChain(chain, game.pile)).validation!.failures.map((failure) => failure.id);

      const reasons: string[] = [];
      for (const other of above(byId(game.info, leaf), game.info)) {
        if (other.id === issuing) continue;
        if (other.issuer === byId(game.info, issuing).issuer) reasons.push((await checked([leaf, other.id, regional, root])).join());
        else {
          const [side, untrusted] = [above(other, game.info)[0]!, game.info.certificates.find((cert) => cert.subject === cert.issuer && cert.id !== root)!];
          reasons.push(`side: ${(await checked([leaf, other.id, side.id, untrusted.id])).join()}`);
        }
      }
      expect(reasons.sort()).toEqual(['basic-constraints,key-usage', 'name-constraints', 'side: trust-anchor', 'validity']);

      const higher: string[] = [];
      for (const other of above(byId(game.info, issuing), game.info)) {
        if (other.id === regional) continue;
        higher.push((await checked([leaf, issuing, other.id, above(other, game.info)[0]!.id])).join());
      }
      expect(higher.sort()).toEqual(['trust-anchor', 'validity']);
    }
  });

  it('nothing on the side branch looks wrong before its last step', () => {
    for (const game of many) {
      const regionals = above(byId(game.info, game.info.leaf), game.info).map((cert) => cert.issuer);
      const side = game.info.certificates.find((cert) => regionals.filter((name) => name === cert.subject).length === 1)!;
      const start = game.info.certificates.find((cert) => cert.issuer === side.subject)!;
      const top = above(side, game.info)[0]!;
      expect([start, side, top].map((cert) => problemWith(cert, game.info))).toEqual([null, null, null]);
      expect(game.info.trust_store).not.toContain(top.id);
    }
  });

  it('a wrong turn comes first, and the good certificate can be in every other place', () => {
    const places = many.map(({ info: seen }) => above(byId(seen, seen.leaf), seen).findIndex((cert) => cert.id === search(seen)![1]));
    expect(places).not.toContain(0);
    // Four places are equally likely. One of them stays empty in 40 games with a chance below 0.005 %.
    expect(new Set(places)).toEqual(new Set([1, 2, 3, 4]));
  });

  it('a name constraint alone does not give the wrong turn away', () => {
    const goodOnes = many.map(({ info: seen }) => byId(seen, search(seen)![1]!).name_constraint);
    // A fair coin for each game: the same side 40 times has a chance of 2 in 2 ** 40.
    expect(goodOnes.some((area) => area === null)).toBe(true);
    expect(goodOnes.some((area) => area !== null)).toBe(true);
    for (const { info: seen } of many) {
      const outside = seen.certificates.filter((cert) => !covers(cert.name_constraint, seen.host));
      expect(outside).toHaveLength(1);
      expect(outside[0]!.subject).toBe(byId(seen, seen.leaf).issuer);
    }
  });

  it('cross-signed certificates share one key, and different names never do', () => {
    for (const { info: seen } of many) {
      const keys = new Map<string, Set<string>>();
      for (const cert of seen.certificates) keys.set(cert.subject, (keys.get(cert.subject) ?? new Set()).add(cert.key_id));
      expect(keys.size).toBe(6);
      expect([...keys.values()].every((set) => set.size === 1)).toBe(true);
      expect(new Set([...keys.values()].flatMap((set) => [...set])).size).toBe(6);
    }
  });
});

describe('every game is fresh', SLOW, () => {
  const different = (values: readonly string[]): number => new Set(values).size;

  it('keys are new', () => {
    const keys = many.flatMap(({ pile: seen }) => seen.certificates.map((item) => bytesToHex(item.cert.publicKey.rawData)));
    expect(different(keys)).toBe(6 * many.length);
  });

  it('serial numbers are positive and never repeat', () => {
    const serials = many.flatMap(({ pile: seen }) => seen.certificates.map((item) => item.cert.serialNumber));
    expect(different(serials)).toBe(PILE_SIZE * many.length);
    expect(serials.every((serial) => /^[4-7]/.test(serial))).toBe(true);
  });

  it('ids, names, hosts and dates are new', () => {
    expect(different(many.map(({ info: seen }) => seen.leaf))).toBeGreaterThan(35);
    expect(different(many.map(({ info: seen }) => byId(seen, seen.leaf).issuer))).toBeGreaterThan(30);
    expect(different(many.map(({ info: seen }) => seen.host.split('.')[0]!))).toBeGreaterThan(1);
    expect(different(many.map(({ info: seen }) => seen.host.split('.').slice(1).join('.')))).toBeGreaterThan(1);
    const dates = (field: 'not_before' | 'not_after') => different(many.map(({ info: seen }) => byId(seen, seen.leaf)[field]));
    expect(dates('not_before')).toBeGreaterThan(25);
    expect(dates('not_after')).toBeGreaterThan(25);
  });

  it('ids and CA names differ within a game, even when the random source repeats itself', async () => {
    const real = crypto.getRandomValues.bind(crypto);
    let last: Uint32Array | null = null;
    const source = vi.spyOn(crypto, 'getRandomValues').mockImplementation((array) => {
      if (!(array instanceof Uint32Array)) return real(array as Uint8Array<ArrayBuffer>) as typeof array;
      if (last) {
        array.set(last);
        last = null;
      } else {
        real(array as Uint32Array<ArrayBuffer>);
        last = array.slice();
      }
      return array;
    });
    try {
      const seen = infoOf(await drawPile());
      expect(source).toHaveBeenCalled();
      expect(different(seen.certificates.map((cert) => cert.id))).toBe(PILE_SIZE);
      expect(different(seen.certificates.map((cert) => cert.subject))).toBe(6);
    } finally {
      source.mockRestore();
    }
  });

  it('the order is new: the leaf and the trusted root move', () => {
    const place = (id: (seen: Info) => string) => different(many.map(({ info: seen }) => String(seen.certificates.findIndex((cert) => cert.id === id(seen)))));
    expect(place((seen) => seen.leaf)).toBeGreaterThan(5);
    expect(place((seen) => seen.trust_store[0]!)).toBeGreaterThan(5);
  });

  it('the expired certificates ended 1 to 60 days ago', () => {
    for (const { info: seen } of many) {
      const old = seen.certificates.filter((cert) => cert.not_after < seen.today);
      expect(old).toHaveLength(2);
      for (const cert of old) {
        const days = (Date.parse(seen.today) - Date.parse(cert.not_after)) / 86_400_000;
        expect(days).toBeGreaterThanOrEqual(1);
        expect(days).toBeLessThanOrEqual(60);
      }
      expect(seen.certificates.every((cert) => cert.not_before < seen.today && cert.not_after !== seen.today)).toBe(true);
    }
    // 80 expired certificates and 60 possible days: about 44 different days are expected.
    const old = many.flatMap(({ info: seen }) => seen.certificates.filter((cert) => cert.not_after < seen.today));
    expect(different(old.map((cert) => cert.not_after))).toBeGreaterThan(20);
    const length = (cert: Fields) => (Date.parse(cert.not_after) - Date.parse(cert.not_before)) / 86_400_000;
    expect(different(old.map((cert) => String(length(cert))))).toBeGreaterThan(30);
  });
});

describe('each win condition on its own', SLOW, () => {
  const judge = async (note: string) => {
    const result = await evaluateChain(answerFor(note), pile);
    return { result, text: explainChain(result, pile) };
  };

  it('every id must be in the pile', async () => {
    const { result, text } = await judge('an id that is not in the pile');
    expect([result.unknownId, result.repeatedId, result.startsWithLeaf, result.won]).toEqual(['cert-none', null, true, false]);
    expect(text).toEqual({ title: 'Unknown certificate id', detail: 'No certificate in the pile has the id "cert-none".' });
  });

  it('no id may come twice, even where the validator would not object', async () => {
    const { result, text } = await judge('the root twice');
    const root = info.trust_store[0]!;
    expect([result.unknownId, result.repeatedId, result.startsWithLeaf, result.won]).toEqual([null, root, true, false]);
    expect(text).toEqual({
      title: 'The same certificate twice',
      detail: `Your list names ${root} more than once. A certificate may appear only once in a chain.`,
    });
    // The lab's validator alone lets a second copy of the self-signed root pass, so the game needs this rule.
    const options = { trustStore: [...pile.trustStore], at: pile.at, host: pile.host, requiredEku: 'serverAuth' as const };
    expect((await validatePath([...result.path], options)).verdict).toBe('ACCEPT');
  });

  it('the list must start with the leaf', async () => {
    const { result, text } = await judge('without the leaf');
    expect([result.unknownId, result.repeatedId, result.startsWithLeaf, result.won]).toEqual([null, null, false, false]);
    expect(result.validation).toBeNull();
    expect(text).toEqual({
      title: 'Your list does not start with the leaf',
      detail: `The first id must be ${info.leaf}, the leaf certificate for mail.campus.test.`,
    });
  });

  it('the list must end at the trusted root', async () => {
    const { text } = await judge('side branch, ends at an untrusted root');
    const last = answerFor('side branch, ends at an untrusted root').at(-1);
    expect(text).toEqual({
      title: 'Your list does not end at a trusted root',
      detail: `The last certificate is ${last} (Root CA 118). It is not in the trust store.`,
    });
  });

  it('every certificate must be signed by the next one', async () => {
    const { text } = await judge('root missing its regional CA');
    const [, issuing, root] = answerFor('root missing its regional CA');
    expect(text).toEqual({
      title: 'Two neighbours do not fit together',
      detail: `${issuing} was signed by Regional CA 207, but the next certificate in your list, ${root}, belongs to Root CA 330.`,
    });
  });

  it('every certificate must be in date', async () => {
    const { text } = await judge('the regional CA certificate has expired');
    expect(text).toEqual({
      title: 'A certificate is out of date',
      detail: `${answerFor('the regional CA certificate has expired')[2]} is valid from 2025-05-05 to 2026-06-10. Today is 2026-06-15.`,
    });
  });

  it('every certificate above the leaf must have the CA flag', async () => {
    const { text } = await judge('the issuing CA certificate has no CA flag');
    expect(text).toEqual({
      title: 'A certificate without the CA flag',
      detail: `${answerFor('the issuing CA certificate has no CA flag')[1]} has is_ca = False, so it may not sign other certificates. In your list it stands above one.`,
    });
  });

  it('the host must be inside every name constraint', async () => {
    const { text } = await judge('the host is outside the name constraint');
    expect(text).toEqual({
      title: 'The host is outside a name constraint',
      detail: `${answerFor('the host is outside the name constraint')[1]} may only be used for library.test and names that end in .library.test. The host is mail.campus.test.`,
    });
  });

  it('when several rules are broken, the first one in the order of the rules is named', async () => {
    const [leaf, issuing, , root] = answerFor('the one good chain') as [string, string, string, string];
    for (const [answer, title] of [
      [[issuing, issuing, 'cert-none'], 'Unknown certificate id'],
      [[root, root], 'The same certificate twice'],
      [[issuing, leaf], 'Your list does not start with the leaf'],
    ] as const) {
      expect(explainChain(await evaluateChain(answer, pile), pile).title, answer.join(' ')).toBe(title);
    }
  });

  it('a chain that keeps every rule wins', async () => {
    const { result, text } = await judge('the one good chain');
    expect(result.won).toBe(true);
    expect(result.validation!.verdict).toBe('ACCEPT');
    expect(text).toEqual({
      title: 'The validator accepts your chain',
      detail: `Your 4 certificates lead from the leaf to the trusted root ${info.trust_store[0]}, and every check passes.`,
    });
  });

  it('the validator gets the host, the day, the purpose and the trust store of this game', async () => {
    const good = answerFor('the one good chain');
    const failed = async (change: Partial<CertificatePile>) =>
      (await evaluateChain(good, { ...pile, ...change })).validation!.failures.map((failure) => failure.id);
    expect(await failed({ host: 'mail.library.test' })).toEqual(['hostname']);
    expect(await failed({ at: new Date('2027-05-01T12:00:00Z') })).toEqual(['validity']);
    expect(await failed({ trustStore: [] })).toEqual(['trust-anchor']);
    const result = await evaluateChain(good, pile);
    expect(result.validation!.checks.map((check) => check.id)).toContain('eku');
    const other = { ...pile, host: 'mail.library.test' };
    expect(explainChain(await evaluateChain(good, other), other)).toEqual({
      title: 'The validator rejects your chain',
      detail: 'This check fails: Server identity (host "mail.library.test").',
    });
  });
});

describe('wrong use ends the game as an error', SLOW, () => {
  it('info() takes no argument', async () => {
    await expect(readInfo(await open(pile), 'leaf')).rejects.toThrow('nothing between the parentheses');
    await expect(readInfo(await open(pile), [1, 2])).rejects.toThrow('nothing between the parentheses');
    for (const nothing of [[], null, undefined]) expect((await readInfo(await open(pile), nothing)).leaf).toBe(info.leaf);
  });

  it(`info() may be called ${INFO_LIMIT} times`, async () => {
    const game = await open(pile);
    for (let call = 0; call < INFO_LIMIT; call += 1) expect(await readInfo(game)).toEqual(info);
    await expect(readInfo(game)).rejects.toThrow('at most 8 calls');
    await expect(submit(game, answerFor('the one good chain'))).rejects.toThrow('This game has ended');
  });

  it('the answer must be a list of ids', async () => {
    const game = await open(pile);
    const text = 'must return a list of certificate ids';
    for (const wrong of ['cert-0001', 5, null, true, { leaf: 'cert-0001' }, new Uint8Array(4), ['cert-0001', 5], ['cert-0001', null], [['cert-0001']]]) {
      expect(() => game.parseResult(wrong)).toThrow(text);
    }
    expect(() => game.parseResult([])).toThrow('must return 1 to 32 ids, but it returned 0');
    expect(() => game.parseResult(Array.from({ length: 33 }, () => 'cert-0001'))).toThrow('must return 1 to 32 ids, but it returned 33');
    expect(() => game.parseResult(['cert-0001', ''])).toThrow('1 to 32 characters, but one of yours has 0');
    expect(() => game.parseResult(['x'.repeat(33)])).toThrow('1 to 32 characters, but one of yours has 33');
    expect(game.parseResult(Array.from({ length: 32 }, () => 'x'.repeat(32)))).toHaveLength(32);
    // Python counts this as 32 characters, and JavaScript's own length says 64.
    expect(game.parseResult(['\u{1F511}'.repeat(32)])).toHaveLength(1);
  });

  it('one game takes one answer', async () => {
    const game = await open(pile);
    await submit(game, answerFor('leaf alone'));
    await expect(submit(game, answerFor('the one good chain'))).rejects.toThrow('This game has ended');
  });
});

describe('after the game', SLOW, () => {
  it('the record holds the answer, each rule, the validator’s checks and the lab’s two builders', async () => {
    const good = answerFor('the one good chain');
    const won = await submit(await open(pile), good);
    expect(won.record).toEqual({
      exercise: 'cross-signed-chain',
      returned_ids: good,
      every_id_is_in_the_pile: true,
      no_id_twice: true,
      starts_with_the_leaf: true,
      validator: 'ACCEPT',
      failed_checks: [],
      naive_builder_of_the_lab: null,
      backtracking_builder_of_the_lab: good,
    });
    const lost = await submit(await open(pile), answerFor('two problems: expired and an untrusted root'));
    expect(lost.record).toMatchObject({ validator: 'REJECT', failed_checks: ['trust-anchor', 'validity'] });
    const refused = await submit(await open(pile), [info.trust_store[0]!, info.trust_store[0]!]);
    expect(refused.record).toMatchObject({ no_id_twice: false, starts_with_the_leaf: false, validator: 'NOT ASKED', failed_checks: [] });
    const unknown = await submit(await open(pile), answerFor('an id that is not in the pile'));
    expect(unknown.record).toMatchObject({ every_id_is_in_the_pile: false, no_id_twice: true, starts_with_the_leaf: true, validator: 'NOT ASKED' });
  });

  it('the trace shows that the program read the pile', async () => {
    const game = await open(pile);
    await readInfo(game);
    const { queries } = await submit(game, [info.leaf]);
    expect(queries).toHaveLength(1);
    expect(queries[0]!.method).toBe('info (public)');
    expect(queries[0]!.output).toContain(`host: ${fixture.host}`);
  });

  it('describeCertificate reads a certificate that lacks the extensions', async () => {
    const keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const cert = await x509.X509CertificateGenerator.createSelfSigned({
      name: 'CN=Bare', keys, signingAlgorithm: { name: 'ECDSA', hash: 'SHA-256' },
      notBefore: new Date('2026-01-01T00:00:00Z'), notAfter: new Date('2026-02-01T00:00:00Z'),
    }, crypto);
    expect(subjectCn(cert)).toBe('Bare');
    expect(describeCertificate({ id: 'bare', nickname: 'bare', role: 'leaf', cert })).toEqual({
      id: 'bare', subject: 'Bare', issuer: 'Bare', key_id: '', issuer_key_id: '',
      not_before: '2026-01-01', not_after: '2026-02-01', is_ca: false, name_constraint: null,
    });
  });
});
