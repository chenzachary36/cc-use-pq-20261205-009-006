import { allowed, disposition, notice } from '../contract/notice.js';
import { ContractError, digest, identifier, int, parse, requireThat, serialize } from '../contract/value.js';
import { unsealNotice } from '../transport/seal.js';

const MAX_NOTICE_ROW = 4096;

function previousNotice(q, route, reference, revision = null) {
  if (revision === null) {
    return q.get('SELECT * FROM notices WHERE route=? AND reference=? ORDER BY revision DESC LIMIT 1', route, reference);
  }
  return q.get('SELECT * FROM notices WHERE route=? AND reference=? AND revision=?', route, reference, revision);
}

function checkedNotice(row) {
  const entry = notice(parse(row.entry, 'saved notice', MAX_NOTICE_ROW));
  requireThat(digest(entry) === row.checksum && entry.reference === row.reference && entry.revision === row.revision &&
    entry.kind === row.kind && entry.classification === row.classification && entry.round === row.round &&
    entry.observedAt === row.observed_at, 'notice-integrity', 'Stored notice differs from its recorded digest');
  return entry;
}

export function readyNotice(context, item, now) {
  if (now >= item.header.expiresAt) return { outcome: 'expired' };
  let entry;
  try {
    entry = unsealNotice(context, item);
  } catch (error) {
    if (!(error instanceof ContractError)) throw error;
    return { outcome: 'unreadable' };
  }
  if (!allowed(item.route, entry)) return { outcome: 'route-scope' };
  if (entry.observedAt > item.header.issuedAt) return { outcome: 'observation-time' };
  return { entry };
}

export function register(q, context, item, now) {
  const inspected = readyNotice(context, item, now);
  if (!inspected.entry) return inspected.outcome;
  const { entry } = inspected;
  const previous = previousNotice(q, item.route.name, entry.reference);
  if (previous) checkedNotice(previous);
  const resolved = disposition(previous && {
    ...previous, observedAt: previous.observed_at,
  }, entry);
  if (resolved.code === 'applied') {
    q.run('INSERT INTO notices VALUES (?,?,?,?,?,?,?,?,?,?)', item.route.name, entry.reference, entry.revision,
      entry.kind, entry.classification, entry.round, entry.observedAt, resolved.checksum, serialize(entry), item.header.sequence);
  }
  return resolved.code;
}

export function inspectNotice(q, route, rawReference, rawRevision = null) {
  const reference = identifier(rawReference, 'notice reference');
  const revision = rawRevision === null ? null : int(rawRevision, 'notice revision', 1);
  const row = previousNotice(q, route.name, reference, revision);
  if (!row) return null;
  const inbound = q.get('SELECT digest,outcome,receipt_digest FROM inbound WHERE route=? AND seq=?', route.name, row.seq);
  requireThat(inbound?.outcome === 'applied' && inbound.receipt_digest,
    'notice-integrity', 'Stored notice has no corresponding accepted delivery');
  return { route: route.name, entry: checkedNotice(row), evidence: { sequence: row.seq, envelope: inbound.digest, receipt: inbound.receipt_digest } };
}
