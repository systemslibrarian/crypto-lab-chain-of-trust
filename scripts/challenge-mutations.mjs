/**
 * One deliberate mistake per entry, in the code that makes the pile and decides who wins the
 * Challenge. check-challenge-mutations.mjs applies them one at a time and requires the named
 * test to fail.
 */
export const sourceFile = 'src/challenge/cross-signed-chain.ts';
export const testFile = 'src/challenge/cross-signed-chain.test.ts';

const numbers = 'keeps the published numbers';
const fields = 'info() gives exactly the fields that the page names, and never says which chain is right';
const noon = 'checks the chain at noon today, for the host in the leaf certificate';
const sameFields = 'gives the same plain fields for every certificate';
const verdicts = 'gives the same verdict and the same first problem for every answer';
const naive = 'the naive way, always the first match, never wins';
const oneChain = 'exactly one of the 13 chains to a root is accepted';
const builders = 'the lab’s naive builder fails and its backtracking builder finds the same chain';
const reasons = 'each wrong turn fails in the validator for its own reason only';
const side = 'nothing on the side branch looks wrong before its last step';
const first = 'a wrong turn comes first, and the good certificate can be in every other place';
const harmless = 'a name constraint alone does not give the wrong turn away';
const shared = 'cross-signed certificates share one key, and different names never do';
const newKeys = 'keys are new';
const serials = 'serial numbers are positive and never repeat';
const newNames = 'ids, names, hosts and dates are new';
const distinctNames = 'ids and CA names differ within a game, even when the random source repeats itself';
const newOrder = 'the order is new: the leaf and the trusted root move';
const expiry = 'the expired certificates ended 1 to 60 days ago';
const inPile = 'every id must be in the pile';
const noRepeat = 'no id may come twice, even where the validator would not object';
const startLeaf = 'the list must start with the leaf';
const endRoot = 'the list must end at the trusted root';
const neighbours = 'every certificate must be signed by the next one';
const inDate = 'every certificate must be in date';
const caFlag = 'every certificate above the leaf must have the CA flag';
const insideNames = 'the host must be inside every name constraint';
const ruleOrder = 'when several rules are broken, the first one in the order of the rules is named';
const wins = 'a chain that keeps every rule wins';
const inputs = 'the validator gets the host, the day, the purpose and the trust store of this game';
const noArgument = 'info() takes no argument';
const callLimit = 'info() may be called 8 times';
const listOfIds = 'the answer must be a list of ids';
const record = 'the record holds the answer, each rule, the validator’s checks and the lab’s two builders';
const bare = 'describeCertificate reads a certificate that lacks the extensions';

export const mutations = [
  // The win conditions, each removed or loosened on its own.
  { name: 'an unknown id is not noticed', owner: inPile,
    before: 'const unknownId = ids.find((id) => !byId.has(id)) ?? null;',
    after: 'const unknownId = ids.slice(0, -1).find((id) => !byId.has(id)) ?? null;' },
  { name: 'a repeated certificate is allowed', owner: noRepeat,
    before: 'const wellFormed = unknownId === null && repeatedId === null && startsWithLeaf;',
    after: 'const wellFormed = unknownId === null && startsWithLeaf;' },
  { name: 'only a repeated leaf is noticed', owner: noRepeat,
    before: 'ids.find((id, index) => ids.indexOf(id) !== index)',
    after: 'ids.find((id, index) => index > 0 && ids[0] === id)' },
  { name: 'a list may start anywhere', owner: startLeaf,
    before: 'const startsWithLeaf = ids[0] === pile.leaf.id;',
    after: 'const startsWithLeaf = ids.length > 0;' },
  { name: 'the leaf may stand anywhere in the list', owner: verdicts,
    before: 'const startsWithLeaf = ids[0] === pile.leaf.id;',
    after: 'const startsWithLeaf = ids.includes(pile.leaf.id);' },
  { name: 'every chain that the validator looked at wins', owner: verdicts,
    before: "won: validation?.verdict === 'ACCEPT' };",
    after: "won: validation !== null };" },
  { name: 'valid signatures are enough to win', owner: verdicts,
    before: "won: validation?.verdict === 'ACCEPT' };",
    after: "won: validation?.signatureChainOk === true };" },
  { name: 'no chain ever wins', owner: wins,
    before: "won: validation?.verdict === 'ACCEPT' };",
    after: "won: validation?.verdict === 'UNKNOWN' };" },

  // What the validator is told.
  { name: 'every root in the pile is trusted', owner: endRoot,
    before: 'trustStore: [...pile.trustStore],',
    after: "trustStore: pile.certificates.filter((item) => item.role === 'root')," },
  { name: 'the validator uses the real clock instead of the day of the game', owner: verdicts,
    before: '  at: pile.at,\n  host: pile.host,',
    after: '  host: pile.host,' },
  { name: 'the validator is not told the host', owner: inputs,
    before: '  at: pile.at,\n  host: pile.host,',
    after: '  at: pile.at,' },
  { name: 'the validator is not told the purpose', owner: inputs,
    before: "  requiredEku: 'serverAuth',\n",
    after: '' },

  // The wrong turns in the pile.
  { name: 'the good certificate may come first', owner: first,
    before: 'while (certificates.find((item) => item.cert.subject === leaf.cert.issuer) === good) certificates = shuffled(made);',
    after: '' },
  { name: 'the naive builder can win', owner: naive,
    before: '=== good) certificates = shuffled(made);',
    after: '!== good) certificates = shuffled(made);' },
  { name: 'the expired issuing CA is in date', owner: reasons,
    before: '{ ...ca, subject: I, issuer: P, ...expired(), nameConstraint: harmless() },',
    after: '{ ...ca, subject: I, issuer: P, ...valid(), nameConstraint: harmless() },' },
  { name: 'the certificate without the CA flag has one', owner: oneChain,
    before: '{ ...ca, subject: I, issuer: P, ...valid(), ca: false },',
    after: '{ ...ca, subject: I, issuer: P, ...valid() },' },
  { name: 'the wrong name constraint covers the host', owner: harmless,
    before: 'nameConstraint: otherDomain },',
    after: 'nameConstraint: domain },' },
  { name: 'the side branch joins the good chain', owner: reasons,
    before: '{ ...ca, subject: I, issuer: Q, ...valid(), nameConstraint: harmless() },',
    after: '{ ...ca, subject: I, issuer: P, ...valid(), nameConstraint: harmless() },' },
  { name: 'the side branch shows its problem at once', owner: side,
    before: '{ ...ca, subject: Q, issuer: U, ...valid(), nameConstraint: harmless() },',
    after: '{ ...ca, subject: Q, issuer: U, ...expired(), nameConstraint: harmless() },' },
  { name: 'the side branch ends at the trusted root', owner: oneChain,
    before: '{ ...ca, subject: Q, issuer: U, ...valid(), nameConstraint: harmless() },',
    after: '{ ...ca, subject: Q, issuer: T, ...valid(), nameConstraint: harmless() },' },
  { name: 'the expired regional CA is in date', owner: expiry,
    before: '{ ...ca, subject: P, issuer: T, ...expired(), nameConstraint: harmless() },',
    after: '{ ...ca, subject: P, issuer: T, ...valid(), nameConstraint: harmless() },' },
  { name: 'the untrusted regional CA certificate leads to the trusted root', owner: oneChain,
    before: '{ ...ca, subject: P, issuer: U, ...valid(), nameConstraint: harmless() },',
    after: '{ ...ca, subject: P, issuer: T, ...valid(), nameConstraint: harmless() },' },
  { name: 'the wrong root is trusted', owner: reasons,
    before: 'const trusted = made[10]!;',
    after: 'const trusted = made[11]!;' },
  { name: 'a harmless constraint is always there', owner: harmless,
    before: '(below(2) === 1 ? domain : null)',
    after: '(below(2) >= 0 ? domain : null)' },
  { name: 'a harmless constraint is never there', owner: harmless,
    before: '(below(2) === 1 ? domain : null)',
    after: '(below(2) === 2 ? domain : null)' },

  // Fresh randomness.
  { name: 'all names share one key pair', owner: shared,
    before: "await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])",
    after: "await ((names as any).pair ??= crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']))" },
  { name: 'every game uses the same keys', owner: newKeys,
    before: "await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])",
    after: "await ((globalThis as any)[`pair${names.indexOf(commonName)}`] ??= crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']))" },
  { name: 'serial numbers can be negative', owner: serials,
    before: '(byte & 0x3f) | 0x40',
    after: 'byte | 0x80' },
  { name: 'every certificate has the same serial number', owner: serials,
    before: 'crypto.getRandomValues(new Uint8Array(8)).map(',
    after: 'new Uint8Array(8).map(' },
  { name: 'the ids give the part of each certificate away', owner: newNames,
    before: "distinct(plans.length, () => `cert-${below(65_536).toString(16).padStart(4, '0')}`)",
    after: "plans.map((_, index) => `cert-${index.toString(16).padStart(4, '0')}`)" },
  { name: 'the CA names are always the same', owner: newNames,
    before: 'distinct(5, () => between(100, 999))',
    after: '[101, 102, 103, 104, 105]' },
  { name: 'the host label is always the same', owner: newNames,
    before: 'HOST_LABELS[below(HOST_LABELS.length)]',
    after: 'HOST_LABELS[0]' },
  { name: 'the domain is always the same', owner: newNames,
    before: 'const [domain, otherDomain] = shuffled(DOMAINS) as [string, string];',
    after: 'const [domain, otherDomain] = [...DOMAINS] as unknown as [string, string];' },
  { name: 'certificates always start on the same day', owner: newNames,
    before: 'notBefore: day(-between(30, 400)), notAfter',
    after: 'notBefore: day(-30), notAfter' },
  { name: 'certificates always end on the same day', owner: newNames,
    before: 'notAfter: day(between(30, 400)) }',
    after: 'notAfter: day(30) }' },
  { name: 'an expired certificate can end today', owner: expiry,
    before: 'const end = -between(1, 60);',
    after: 'const end = -between(0, 0);' },
  { name: 'an expired certificate always ends on the same day', owner: expiry,
    before: 'const end = -between(1, 60);',
    after: 'const end = -between(30, 30);' },
  { name: 'an expired certificate always lasts equally long', owner: expiry,
    before: 'day(end - between(200, 400))',
    after: 'day(end - 300)' },
  { name: 'two certificates or two CAs can get the same name', owner: distinctNames,
    before: 'while (found.size < count) found.add(draw());\n  return [...found];',
    after: 'void found;\n  return Array.from({ length: count }, draw);' },
  { name: 'the pile is not shuffled', owner: newOrder,
    before: 'let certificates = shuffled(made);\n  while (certificates.find((item) => item.cert.subject === leaf.cert.issuer) === good) certificates = shuffled(made);',
    after: 'const certificates = [...made].reverse();\n  void good;' },
  { name: 'the check is made at midnight', owner: noon,
    before: 'at: new Date(midnight + DAY / 2)',
    after: 'at: new Date(midnight)' },

  // What info() discloses.
  { name: 'the host is missing', owner: fields,
    before: '    host: pile.host,\n    leaf: pile.leaf.id,',
    after: '    leaf: pile.leaf.id,' },
  { name: 'info() names the wrong leaf', owner: sameFields,
    before: '    leaf: pile.leaf.id,\n    trust_store',
    after: '    leaf: pile.trustStore[0]!.id,\n    trust_store' },
  { name: 'info() shows the real day instead of the day of the game', owner: sameFields,
    before: 'today: dateOnly(pile.at),',
    after: 'today: dateOnly(new Date()),' },
  { name: 'info() trusts the wrong root', owner: sameFields,
    before: 'trust_store: pile.trustStore.map((item) => item.id),',
    after: "trust_store: pile.certificates.filter((item) => item.role === 'root' && !pile.trustStore.includes(item)).map((item) => item.id)," },
  { name: 'info() says which part each certificate plays', owner: fields,
    before: '    id: item.id,\n    subject:',
    after: '    id: item.id,\n    role: item.role,\n    subject:' },
  { name: 'subject and issuer are the same', owner: sameFields,
    before: "issuer: cert.issuerName.getField('CN')[0] ?? '',",
    after: "issuer: cert.subjectName.getField('CN')[0] ?? ''," },
  { name: 'the key ids are swapped', owner: sameFields,
    before: "issuer_key_id: (cert.getExtension(x509.AuthorityKeyIdentifierExtension)?.keyId ?? '')",
    after: "issuer_key_id: (cert.getExtension(x509.SubjectKeyIdentifierExtension)?.keyId ?? '')" },
  { name: 'the subject is hidden', owner: sameFields,
    before: "subject: subjectCn(cert) ?? '',",
    after: "subject: ''," },
  { name: 'the key of the subject shows the key of the issuer', owner: sameFields,
    before: "key_id: (cert.getExtension(x509.SubjectKeyIdentifierExtension)?.keyId ?? '')",
    after: "key_id: (cert.getExtension(x509.AuthorityKeyIdentifierExtension)?.keyId ?? '')" },
  { name: 'the start date shows the end date', owner: sameFields,
    before: '    not_before: dateOnly(cert.notBefore),',
    after: '    not_before: dateOnly(cert.notAfter),' },
  { name: 'the end date shows the start date', owner: sameFields,
    before: '    not_after: dateOnly(cert.notAfter),',
    after: '    not_after: dateOnly(cert.notBefore),' },
  { name: 'every certificate claims the CA flag', owner: sameFields,
    before: 'is_ca: cert.getExtension(x509.BasicConstraintsExtension)?.ca ?? false,',
    after: 'is_ca: cert.getExtension(x509.BasicConstraintsExtension) !== null,' },
  { name: 'a missing CA flag is read as a CA', owner: bare,
    before: '?.ca ?? false,',
    after: '?.ca ?? true,' },
  { name: 'the name constraint is hidden', owner: sameFields,
    before: 'name_constraint: parseNameConstraints(cert)?.permittedDns[0] ?? null,',
    after: 'name_constraint: parseNameConstraints(cert)?.excludedDns[0] ?? null,' },

  // The explanations.
  { name: 'a repeated id is named before an unknown id', owner: ruleOrder,
    before: 'if (result.unknownId !== null) {',
    after: 'if (result.unknownId !== null && result.repeatedId === null) {' },
  { name: 'a missing leaf is named before a repeated id', owner: ruleOrder,
    before: 'if (result.repeatedId !== null) {',
    after: 'if (result.repeatedId !== null && result.startsWithLeaf) {' },
  { name: 'the reason for a signature problem names the wrong neighbour', owner: neighbours,
    before: 'const next = result.path[where + 1];',
    after: 'const next = result.path[where];' },
  { name: 'the reason for a date problem shows only the start', owner: inDate,
    before: 'to ${dateOnly(item!.cert.notAfter)}.',
    after: 'to ${dateOnly(item!.cert.notBefore)}.' },
  { name: 'the reason for a CA problem names the last certificate', owner: caFlag,
    before: 'const item = result.path[where];',
    after: 'const item = result.path.at(-1);' },
  { name: 'the reason for a name problem names a harmless certificate', owner: insideNames,
    before: 'return names !== undefined && !names.some(',
    after: 'return names === undefined || !names.some(' },

  // Limits, parsing and the record.
  { name: 'info() accepts an argument', owner: noArgument,
    before: "if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');",
    after: '' },
  { name: 'info() may be called more often', owner: callLimit,
    before: 'publicLimit: INFO_LIMIT,',
    after: 'publicLimit: INFO_LIMIT + 1,' },
  { name: 'the published limit of info() changes', owner: numbers,
    before: 'export const INFO_LIMIT = 8;',
    after: 'export const INFO_LIMIT = 9;' },
  { name: 'the published size of the pile changes', owner: numbers,
    before: 'export const PILE_SIZE = 12;',
    after: 'export const PILE_SIZE = 13;' },
  { name: 'the published number of issuing certificates changes', owner: numbers,
    before: 'export const ISSUING_CERTIFICATES = 5;',
    after: 'export const ISSUING_CERTIFICATES = 4;' },
  { name: 'the published number of regional certificates changes', owner: numbers,
    before: 'export const REGIONAL_CERTIFICATES = 3;',
    after: 'export const REGIONAL_CERTIFICATES = 2;' },
  { name: 'items that are not text are accepted', owner: listOfIds,
    before: "if (!Array.isArray(raw) || raw.some((id) => typeof id !== 'string')) {",
    after: 'if (!Array.isArray(raw)) {' },
  { name: 'one text is taken for a list', owner: listOfIds,
    before: "if (!Array.isArray(raw) || raw.some((id) => typeof id !== 'string')) {",
    after: "if (typeof raw === 'string') return [raw];\n  if (!Array.isArray(raw) || raw.some((id) => typeof id !== 'string')) {" },
  { name: 'an empty list is accepted', owner: listOfIds,
    before: 'if (raw.length < 1 || raw.length > MAX_IDS) {',
    after: 'if (raw.length > MAX_IDS) {' },
  { name: 'a list may be too long', owner: listOfIds,
    before: 'if (raw.length < 1 || raw.length > MAX_IDS) {',
    after: 'if (raw.length < 1 || raw.length > MAX_IDS + 1) {' },
  { name: 'an id may be empty', owner: listOfIds,
    before: 'length < 1 || length > MAX_ID_LENGTH',
    after: 'length > MAX_ID_LENGTH' },
  { name: 'an id may be too long', owner: listOfIds,
    before: 'length < 1 || length > MAX_ID_LENGTH',
    after: 'length < 1 || length > MAX_ID_LENGTH + 1' },
  { name: 'characters are not counted as in Python', owner: listOfIds,
    before: '.map((id) => [...id].length)',
    after: '.map((id) => id.length)' },
  { name: 'the record swaps the two builders', owner: builders,
    before: 'return { naive: await build(false), backtracking: await build(true) };',
    after: 'return { naive: await build(true), backtracking: await build(false) };' },
  { name: 'the record hides the failed checks', owner: record,
    before: 'failed_checks: result.validation?.failures.map((failure) => failure.id) ?? [],',
    after: 'failed_checks: [],' },
  { name: 'the record hides a repeated id', owner: record,
    before: 'no_id_twice: result.repeatedId === null,',
    after: 'no_id_twice: true,' },
  { name: 'the record hides an unknown id', owner: record,
    before: 'every_id_is_in_the_pile: result.unknownId === null,',
    after: 'every_id_is_in_the_pile: true,' },
  { name: 'the record hides a list without the leaf', owner: record,
    before: 'starts_with_the_leaf: result.startsWithLeaf,',
    after: 'starts_with_the_leaf: true,' },
];
