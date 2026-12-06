import { routeFor } from '../contract/directory.js';
import { notice } from '../contract/notice.js';
import { digest, identifier, int, parse, requireThat, serialize } from '../contract/value.js';
import { record } from '../storage/audit.js';
import { routeState, stepRoute } from '../storage/database.js';
import { bundle, MAX_ITEMS, readBundle } from '../transport/bundle.js';
import { authenticateConfirmation, bindConfirmation } from '../transport/confirm.js';
import { authenticateEnvelope, makeEnvelope } from '../transport/seal.js';

const MAX_ENVELOPE = 10_000;
const MAX_RECEIPT = 4096;

export function storedEnvelope(context, row) {
  const seal = authenticateEnvelope(context, parse(row.envelope, 'stored envelope', MAX_ENVELOPE), 'sender');
  requireThat(seal.fingerprint === row.digest && seal.header.route === row.route && seal.header.sequence === row.seq &&
    seal.header.issuedAt === row.sent_at && seal.header.expiresAt === row.expires_at,
    'outbox-integrity', 'Stored envelope no longer matches the recorded dispatch');
  return seal;
}

export function issue(db, context, raw, now) {
  const route = routeFor(context, raw.route, 'sender');
  const operation = identifier(raw.operation, 'dispatch operation');
  const entry = notice(raw.entry);
  const fingerprint = digest(entry);
  const ttl = int(raw.lifetime ?? route.lifetimeMs, 'requested lifetime', 1, route.lifetimeMs);
  return db.write(now, q => {
    const prior = q.get('SELECT * FROM outgoing WHERE route=? AND operation=?', route.name, operation);
    if (prior) {
      requireThat(prior.entry_digest === fingerprint && prior.expires_at - prior.sent_at === ttl,
        'operation-conflict', 'Operation already identifies a different dispatch');
      storedEnvelope(context, prior);
      return { route: route.name, sequence: prior.seq, digest: prior.digest, duplicate: true };
    }
    const state = routeState(q, route);
    requireThat(state.head_seq - state.confirmed_seq < route.maxOpen, 'send-window',
      'Unconfirmed sequence window is full');
    const sequence = state.head_seq + 1;
    const envelope = makeEnvelope(context, route, entry, {
      sequence, previous: state.head_digest, issuedAt: now, expiresAt: now + ttl,
    });
    q.run('INSERT INTO outgoing VALUES (?,?,?,?,?,?,?,?)', route.name, sequence, envelope.fingerprint,
      fingerprint, serialize(envelope.packet), now, now + ttl, operation);
    stepRoute(q, route, state, { sequence, digest: envelope.fingerprint });
    record(q, now, route, 'queued', sequence, envelope.fingerprint);
    return { route: route.name, sequence, digest: envelope.fingerprint, duplicate: false };
  });
}

export function exportOutgoing(db, context, name, limit, after = 0) {
  const route = routeFor(context, name, 'sender');
  int(limit, 'export limit', 1, MAX_ITEMS);
  int(after, 'sequence cursor');
  return db.read(q => {
    const rows = q.all(`SELECT o.* FROM outgoing o
      LEFT JOIN confirmations c ON c.route=o.route AND c.seq=o.seq
      WHERE o.route=? AND o.seq>? AND c.seq IS NULL ORDER BY o.seq LIMIT ?`, route.name, after, limit);
    const packets = rows.map(row => storedEnvelope(context, row).packet);
    return bundle(context.trusted.document.network, 'envelopes', packets);
  });
}

function recognize(q, context, item, now) {
  const { body, route, fingerprint } = item;
  const outgoing = q.get('SELECT * FROM outgoing WHERE route=? AND seq=?', route.name, body.sequence);
  requireThat(outgoing, 'unknown-confirmation', 'Confirmation is for an unknown dispatch');
  const stored = storedEnvelope(context, outgoing);
  bindConfirmation(item, stored.header, stored.fingerprint, now);
  const prior = q.get('SELECT digest,document,outcome FROM confirmations WHERE route=? AND seq=?', route.name, body.sequence);
  if (prior) {
    const checked = authenticateConfirmation(context, parse(prior.document, 'stored confirmation', MAX_RECEIPT));
    requireThat(prior.digest === checked.fingerprint && prior.outcome === checked.body.outcome,
      'outbox-integrity', 'Stored confirmation no longer matches the recorded receipt');
    requireThat(prior.digest === fingerprint, 'confirmation-conflict', 'A different terminal confirmation was already recorded');
    return { route: route.name, sequence: body.sequence, outcome: body.outcome, duplicate: true };
  }
  q.run('INSERT INTO confirmations VALUES (?,?,?,?,?,?)', route.name, body.sequence, fingerprint, serialize(item.document), now, body.outcome);
  record(q, now, route, 'confirmed', body.sequence, body.envelope, { evidence: fingerprint, outcome: body.outcome });
  return { route: route.name, sequence: body.sequence, outcome: body.outcome, duplicate: false };
}

function moveConfirmed(q, route) {
  const state = routeState(q, route);
  const firstMissing = q.get(`SELECT o.seq FROM outgoing o
    LEFT JOIN confirmations c ON c.route=o.route AND c.seq=o.seq
    WHERE o.route=? AND o.seq>? AND c.seq IS NULL ORDER BY o.seq LIMIT 1`, route.name, state.confirmed_seq);
  const frontier = firstMissing ? firstMissing.seq - 1 : state.head_seq;
  if (frontier > state.confirmed_seq) {
    q.run('UPDATE routes SET confirmed_seq=? WHERE name=?', frontier, route.name);
  }
  return frontier;
}

export function importConfirmations(db, context, raw, now) {
  const items = readBundle(context, raw, 'confirmations', authenticateConfirmation, item => item.body);
  return db.write(now, q => {
    const receipts = items.map(item => recognize(q, context, item, now));
    const routes = new Map(items.map(({ route }) => [route.name, route]));
    const confirmed = [...routes.values()].map(route => ({ route: route.name, through: moveConfirmed(q, route) }));
    return { receipts, confirmed };
  });
}

export function dispatchStatus(q, context, route, rawSequence) {
  const seq = int(rawSequence, 'sequence', 1);
  const outbox = q.get('SELECT * FROM outgoing WHERE route=? AND seq=?', route.name, seq);
  if (!outbox) return null;
  const item = storedEnvelope(context, outbox);
  const row = q.get('SELECT digest,document,outcome,learned_at FROM confirmations WHERE route=? AND seq=?', route.name, seq);
  let confirmed = null;
  if (row) {
    const proof = authenticateConfirmation(context, parse(row.document, 'stored confirmation', MAX_RECEIPT));
    bindConfirmation(proof, item.header, item.fingerprint, row.learned_at);
    requireThat(row.digest === proof.fingerprint && row.outcome === proof.body.outcome,
      'outbox-integrity', 'Stored confirmation no longer matches the recorded receipt');
    confirmed = { digest: proof.fingerprint, outcome: proof.body.outcome, decidedAt: proof.body.decidedAt };
  }
  return { route: route.name, sequence: seq, digest: item.fingerprint,
    issuedAt: item.header.issuedAt, expiresAt: item.header.expiresAt, confirmed };
}
