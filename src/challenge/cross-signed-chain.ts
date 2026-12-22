/**
 * Challenge game: build one chain from a leaf to a trusted root out of a shuffled pile of
 * real certificates.
 *
 * Several certificates in the pile carry the same name and the same key, because the CAs are
 * cross-signed. Only one of them leads to the trusted root and passes every check. The student
 * sees plain fields read from the certificates. The answer is judged by the lab's own
 * validatePath. Nothing here re-implements it.
 */

import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { buildAndValidate } from '../pki/build';
import { OID_SERVER_AUTH } from '../pki/certgen';
import { bytesToHex } from '../pki/hex';
import { dnsNameInSubtree, makeNameConstraintsExtension, parseNameConstraints } from '../pki/nameconstraints';
import type { CheckId, LabCert, ValidateOptions, ValidationResult } from '../pki/types';
import { subjectCn, validatePath } from '../pki/validate';
import * as x509 from '../pki/x509';

/** `oracle.info()` is free and always returns the same values within one game. */
export const INFO_LIMIT = 8;
/** Certificates in every pile, with the leaf and both roots. */
export const PILE_SIZE = 12;
/** Certificates that carry the name of the leaf's issuer. Exactly one of them is right. */
export const ISSUING_CERTIFICATES = 5;
/** Certificates that carry the name of the regional CA on the good chain. One is right. */
export const REGIONAL_CERTIFICATES = 3;
/** The longest answer, in ids, and the longest id, in characters. */
export const MAX_IDS = 32;
export const MAX_ID_LENGTH = 32;

const DAY = 24 * 60 * 60 * 1000;
const DOMAINS = ['campus.test', 'clinic.test', 'library.test', 'museum.test', 'harbor.test', 'orchard.test'] as const;
const HOST_LABELS = ['mail', 'shop', 'files', 'portal', 'calendar', 'tickets'] as const;

/** Everything that one game fixes before the student answers. */
export interface CertificatePile {
  /** Noon (UTC) of the day on which the chain is checked. */
  readonly at: Date;
  readonly host: string;
  readonly leaf: LabCert;
  readonly trustStore: readonly LabCert[];
  /** Every certificate, with the leaf and the roots, in the order in which the student sees them. */
  readonly certificates: readonly LabCert[];
}

export interface ChainEvaluation {
  /** The first id that no certificate in the pile has. */
  readonly unknownId: string | null;
  /** The first id that comes a second time. */
  readonly repeatedId: string | null;
  readonly startsWithLeaf: boolean;
  /** The certificates that the ids name; empty when an id is unknown. */
  readonly path: readonly LabCert[];
  /** The answer of the lab's validator. It is asked only when the three rules above hold. */
  readonly validation: ValidationResult | null;
  readonly won: boolean;
}

/* ---------- Random choices ---------- */

/** A random whole number from 0 to limit - 1. Every value is equally likely. */
function below(limit: number): number {
  const range = 2 ** 32 - (2 ** 32 % limit);
  const draw = new Uint32Array(1);
  do crypto.getRandomValues(draw); while (draw[0]! >= range);
  return draw[0]! % limit;
}

const between = (low: number, high: number): number => low + below(high - low + 1);

function shuffled<T>(items: readonly T[]): T[] {
  const out = [...items];
  for (let last = out.length - 1; last > 0; last -= 1) {
    const other = below(last + 1);
    [out[last], out[other]] = [out[other]!, out[last]!];
  }
  return out;
}

/** `count` different values from a source of random values. */
function distinct<T>(count: number, draw: () => T): T[] {
  const found = new Set<T>();
  while (found.size < count) found.add(draw());
  return [...found];
}

/* ---------- Making the pile ---------- */

/** One name with one key pair. A cross-signed CA has several certificates for the same party. */
interface Party {
  readonly commonName: string;
  readonly keys: CryptoKeyPair;
}

interface Issue {
  readonly role: LabCert['role'];
  readonly subject: Party;
  readonly issuer: Party;
  readonly notBefore: Date;
  readonly notAfter: Date;
  readonly ca: boolean;
  readonly nameConstraint?: string | null;
  readonly host?: string;
}

const dn = (party: Party): string => `CN=${party.commonName}, O=Chain of Trust Lab`;

async function issue(id: string, plan: Issue): Promise<LabCert> {
  const flags = x509.KeyUsageFlags;
  const extensions: x509.Extension[] = [
    await x509.SubjectKeyIdentifierExtension.create(plan.subject.keys.publicKey, false, crypto),
    await x509.AuthorityKeyIdentifierExtension.create(plan.issuer.keys.publicKey, false, crypto),
    new x509.BasicConstraintsExtension(plan.ca, undefined, true),
    new x509.KeyUsagesExtension(plan.ca ? flags.keyCertSign | flags.cRLSign : flags.digitalSignature, true),
  ];
  if (plan.nameConstraint) extensions.push(makeNameConstraintsExtension({ permittedDns: [plan.nameConstraint] }));
  if (plan.host) {
    extensions.push(
      new x509.SubjectAlternativeNameExtension([{ type: 'dns', value: plan.host }], false),
      new x509.ExtendedKeyUsageExtension([OID_SERVER_AUTH], false),
    );
  }
  const cert = await x509.X509CertificateGenerator.create({
    serialNumber: bytesToHex(crypto.getRandomValues(new Uint8Array(8)).map((byte, index) => (index === 0 ? (byte & 0x3f) | 0x40 : byte))),
    subject: dn(plan.subject),
    issuer: dn(plan.issuer),
    notBefore: plan.notBefore,
    notAfter: plan.notAfter,
    signingAlgorithm: { name: 'ECDSA', hash: 'SHA-256' },
    publicKey: plan.subject.keys.publicKey,
    signingKey: plan.issuer.keys.privateKey,
    extensions,
  }, crypto);
  return { id, nickname: id, role: plan.role, cert };
}

/**
 * Twelve fresh certificates. With one letter for each name:
 *
 *   leaf <- I (5 certificates) <- P (3 certificates) <- T (trusted root)
 *                              <- Q (1 certificate)  <- U (a root that nobody trusts)
 *
 * Exactly one chain passes: leaf, the good I, the good P, T.
 */
export async function drawPile(now: Date = new Date()): Promise<CertificatePile> {
  const midnight = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  const day = (offset: number): Date => new Date(midnight + offset * DAY);
  const valid = () => ({ notBefore: day(-between(30, 400)), notAfter: day(between(30, 400)) });
  const expired = () => {
    const end = -between(1, 60);
    return { notBefore: day(end - between(200, 400)), notAfter: day(end) };
  };

  const [domain, otherDomain] = shuffled(DOMAINS) as [string, string];
  const host = `${HOST_LABELS[below(HOST_LABELS.length)]}.${domain}`;
  // A name constraint that covers the host is harmless, so half of the other CAs carry one.
  const harmless = (): string | null => (below(2) === 1 ? domain : null);

  const numbers = distinct(5, () => between(100, 999));
  const names = [host, `Issuing CA ${numbers[0]}`, `Regional CA ${numbers[1]}`, `Regional CA ${numbers[2]}`, `Root CA ${numbers[3]}`, `Root CA ${numbers[4]}`];
  const [site, I, P, Q, T, U] = (await Promise.all(names.map(async (commonName): Promise<Party> => ({
    commonName,
    keys: await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']),
  })))) as [Party, Party, Party, Party, Party, Party];

  const ca = { role: 'intermediate', ca: true } as const;
  const root = { role: 'root', ca: true } as const;
  const plans: Issue[] = [
    { role: 'leaf', subject: site, issuer: I, ...valid(), ca: false, host },
    // Five certificates for the issuing CA.
    { ...ca, subject: I, issuer: P, ...valid(), nameConstraint: harmless() }, // the good one
    { ...ca, subject: I, issuer: P, ...expired(), nameConstraint: harmless() },
    { ...ca, subject: I, issuer: P, ...valid(), ca: false },
    { ...ca, subject: I, issuer: P, ...valid(), nameConstraint: otherDomain },
    { ...ca, subject: I, issuer: Q, ...valid(), nameConstraint: harmless() }, // the side branch
    // Three certificates for the regional CA above it.
    { ...ca, subject: P, issuer: T, ...valid(), nameConstraint: harmless() }, // the good one
    { ...ca, subject: P, issuer: T, ...expired(), nameConstraint: harmless() },
    { ...ca, subject: P, issuer: U, ...valid(), nameConstraint: harmless() },
    // The side branch looks fine here too. It ends one step later, at the untrusted root.
    { ...ca, subject: Q, issuer: U, ...valid(), nameConstraint: harmless() },
    { ...root, subject: T, issuer: T, ...valid() },
    { ...root, subject: U, issuer: U, ...valid() },
  ];
  const ids = distinct(plans.length, () => `cert-${below(65_536).toString(16).padStart(4, '0')}`);
  const made = await Promise.all(plans.map((plan, index) => issue(ids[index]!, plan)));
  const [leaf, good] = made as [LabCert, LabCert];
  const trusted = made[10]!;

  // As in the lab's bag, a wrong turn comes first. So the naive builder never finds the chain.
  let certificates = shuffled(made);
  while (certificates.find((item) => item.cert.subject === leaf.cert.issuer) === good) certificates = shuffled(made);

  return { at: new Date(midnight + DAY / 2), host, leaf, trustStore: [trusted], certificates };
}

/* ---------- What the student sees ---------- */

const dateOnly = (date: Date): string => date.toISOString().slice(0, 10);

/** The plain fields of one certificate, read from the certificate itself. */
export function describeCertificate(item: LabCert): Record<string, WireValue> {
  const { cert } = item;
  return {
    id: item.id,
    subject: subjectCn(cert) ?? '',
    issuer: cert.issuerName.getField('CN')[0] ?? '',
    key_id: (cert.getExtension(x509.SubjectKeyIdentifierExtension)?.keyId ?? '').slice(0, 8),
    issuer_key_id: (cert.getExtension(x509.AuthorityKeyIdentifierExtension)?.keyId ?? '').slice(0, 8),
    not_before: dateOnly(cert.notBefore),
    not_after: dateOnly(cert.notAfter),
    is_ca: cert.getExtension(x509.BasicConstraintsExtension)?.ca ?? false,
    name_constraint: parseNameConstraints(cert)?.permittedDns[0] ?? null,
  };
}

export function describePile(pile: CertificatePile): WireValue {
  return {
    today: dateOnly(pile.at),
    host: pile.host,
    leaf: pile.leaf.id,
    trust_store: pile.trustStore.map((item) => item.id),
    certificates: pile.certificates.map(describeCertificate),
  };
}

/* ---------- Judging ---------- */

const validateOptions = (pile: CertificatePile): ValidateOptions => ({
  trustStore: [...pile.trustStore],
  at: pile.at,
  host: pile.host,
  requiredEku: 'serverAuth',
});

/** Check the three rules about the list, then ask the lab's validator. */
export async function evaluateChain(ids: readonly string[], pile: CertificatePile): Promise<ChainEvaluation> {
  const byId = new Map(pile.certificates.map((item) => [item.id, item]));
  const unknownId = ids.find((id) => !byId.has(id)) ?? null;
  const repeatedId = ids.find((id, index) => ids.indexOf(id) !== index) ?? null;
  const startsWithLeaf = ids[0] === pile.leaf.id;
  const path = unknownId === null ? ids.map((id) => byId.get(id)!) : [];

  const wellFormed = unknownId === null && repeatedId === null && startsWithLeaf;
  const validation = wellFormed ? await validatePath([...path], validateOptions(pile)) : null;
  return { unknownId, repeatedId, startsWithLeaf, path, validation, won: validation?.verdict === 'ACCEPT' };
}

/** Say what happened in plain words, naming the first rule or check that failed. */
export function explainChain(
  result: ChainEvaluation,
  pile: CertificatePile,
): { readonly title: string; readonly detail: string } {
  if (result.unknownId !== null) {
    return {
      title: 'Unknown certificate id',
      detail: `No certificate in the pile has the id "${result.unknownId}".`,
    };
  }
  if (result.repeatedId !== null) {
    return {
      title: 'The same certificate twice',
      detail: `Your list names ${result.repeatedId} more than once. A certificate may appear only once in a chain.`,
    };
  }
  if (!result.startsWithLeaf) {
    return {
      title: 'Your list does not start with the leaf',
      detail: `The first id must be ${pile.leaf.id}, the leaf certificate for ${pile.host}.`,
    };
  }
  const problem = result.validation?.failures[0];
  if (!problem) {
    return {
      title: 'The validator accepts your chain',
      detail: `Your ${result.path.length} certificates lead from the leaf to the trusted root ${result.path.at(-1)!.id}, and every check passes.`,
    };
  }

  const where = result.path.findIndex((item) => item.id === problem.certId);
  const item = result.path[where];
  const next = result.path[where + 1];
  const explanations: Partial<Record<CheckId, () => { title: string; detail: string }>> = {
    'trust-anchor': () => ({
      title: 'Your list does not end at a trusted root',
      detail: `The last certificate is ${item!.id} (${subjectCn(item!.cert)}). It is not in the trust store.`,
    }),
    signature: () => ({
      title: 'Two neighbours do not fit together',
      detail: `${item!.id} was signed by ${describeCertificate(item!).issuer}, but the next certificate in your list, ${next!.id}, belongs to ${subjectCn(next!.cert)}.`,
    }),
    validity: () => ({
      title: 'A certificate is out of date',
      detail: `${item!.id} is valid from ${dateOnly(item!.cert.notBefore)} to ${dateOnly(item!.cert.notAfter)}. Today is ${dateOnly(pile.at)}.`,
    }),
    'basic-constraints': () => ({
      title: 'A certificate without the CA flag',
      detail: `${item!.id} has is_ca = False, so it may not sign other certificates. In your list it stands above one.`,
    }),
    'name-constraints': () => {
      const limit = result.path.find((above) => {
        const names = parseNameConstraints(above.cert)?.permittedDns;
        return names !== undefined && !names.some((name) => dnsNameInSubtree(pile.host, name));
      })!;
      return {
        title: 'The host is outside a name constraint',
        detail: `${limit.id} may only be used for ${describeCertificate(limit).name_constraint} and names that end in .${describeCertificate(limit).name_constraint}. The host is ${pile.host}.`,
      };
    },
  };
  return explanations[problem.id]?.() ?? { title: 'The validator rejects your chain', detail: `This check fails: ${problem.label}.` };
}

function readIds(raw: unknown): readonly string[] {
  if (!Array.isArray(raw) || raw.some((id) => typeof id !== 'string')) {
    throw new Error('build_input(oracle) must return a list of certificate ids, for example ["cert-01ab", "cert-23cd"]. Every id is text.');
  }
  if (raw.length < 1 || raw.length > MAX_IDS) {
    throw new Error(`build_input(oracle) must return 1 to ${MAX_IDS} ids, but it returned ${raw.length}.`);
  }
  // Count whole characters, as Python does, and not the two halves of an emoji.
  const wrongLength = (raw as string[]).map((id) => [...id].length).find((length) => length < 1 || length > MAX_ID_LENGTH);
  if (wrongLength !== undefined) throw new Error(`An id has 1 to ${MAX_ID_LENGTH} characters, but one of yours has ${wrongLength}.`);
  return raw as string[];
}

/** What the lab's own two builders do with the same pile. Only the record shows it, after the game. */
export async function runLabBuilders(pile: CertificatePile): Promise<{ readonly naive: readonly string[] | null; readonly backtracking: readonly string[] | null }> {
  const bag = pile.certificates.filter((item) => item !== pile.leaf);
  const build = async (backtrack: boolean): Promise<readonly string[] | null> => {
    const outcome = await buildAndValidate({ leaf: pile.leaf, bag, validateOpts: validateOptions(pile), backtrack });
    return outcome.path?.map((item) => item.id) ?? null;
  };
  return { naive: await build(false), backtracking: await build(true) };
}

export interface CrossSignedChainOptions {
  /** A fixed pile for tests. Real games always draw a new one. */
  readonly pile?: CertificatePile;
}

/** One fresh game for the browser Challenge. */
export async function createCrossSignedChainChallenge(
  options: CrossSignedChainOptions = {},
): Promise<StudentGame<readonly string[]>> {
  const pile = options.pile ?? await drawPile();
  const info = describePile(pile);

  return createBudgetedGame<readonly string[]>({
    budget: 0,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return info;
        },
      },
    },
    parseResult: readIds,
    async judge(answer: readonly string[]): Promise<KitJudgement> {
      const result = await evaluateChain(answer, pile);
      const builders = await runLabBuilders(pile);
      return {
        won: result.won,
        ...explainChain(result, pile),
        record: {
          exercise: 'cross-signed-chain',
          returned_ids: [...answer],
          every_id_is_in_the_pile: result.unknownId === null,
          no_id_twice: result.repeatedId === null,
          starts_with_the_leaf: result.startsWithLeaf,
          validator: result.validation?.verdict ?? 'NOT ASKED',
          failed_checks: result.validation?.failures.map((failure) => failure.id) ?? [],
          naive_builder_of_the_lab: builders.naive === null ? null : [...builders.naive],
          backtracking_builder_of_the_lab: builders.backtracking === null ? null : [...builders.backtracking],
        },
      };
    },
  });
}
