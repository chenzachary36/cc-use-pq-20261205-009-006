import { routeFor } from '../contract/directory.js';
import { int, parse, requireThat, serialize } from '../contract/value.js';
import { record } from '../storage/audit.js';
import { routeState, stepRoute } from '../storage/database.js';
import { bundle, MAX_ITEMS, readBundle } from '../transport/bundle.js';
import { authenticateConfirmation, makeConfirmation } from '../transport/confirm.js';
import { authenticateEnvelope, enforceArrival } from '../transport/seal.js';
import { withdrawalBlocks } from './withdrawal.js';
import { register } from './register.js';

function savedIncoming(context, row) {
  const item = authenticateEnvelope(context, parse(row.envelope, 'stored envelope', 10_000));
  requireThat(item.header.route === row.route && item.header.sequence === row.seq && item.fingerprint === row.digest &&
    item.header.previous === row.previous, 'inbox-integrity', 'Stored envelope does not match its authenticated history');
  return item;
}

function savedConfirmation(context, row) {
  const receipt = authenticateConfirmation(context, parse(row.receipt, 'stored receipt', 4096), 'receiver');
  requireThat(receipt.body.route === row.route && receipt.body.sequence === row.seq && receipt.body.envelope === row.digest &&
    receipt.fingerprint === row.receipt_digest && receipt.body.outcome === row.outcome &&
    receipt.body.receivedAt === row.arrived_at && receipt.body.decidedAt === row.decided_at,
    'inbox-integrity', 'Stored receipt does not match the processed envelope');
  return receipt.document;
}

function acceptPosition(q, item, now) {
  const { header, route, fingerprint } = item;
  const old = q.get('SELECT * FROM inbound WHERE route=? AND seq=?', route.name, header.sequence);
  if (old) {
    requireThat(old.digest === fingerprint, 'sequence-conflict', 'Sequence already identifies a different envelope');
    return old;
  }
  enforceArrival(item, now);
  const state = routeState(q, route);
  requireThat(header.sequence > state.head_seq, 'inbox-integrity', 'Processed sequence is missing from the inbox');
  requireThat(header.sequence - state.head_seq <= route.maxGap + 1, 'receive-window',
    'Envelope is further ahead than the authorized receive window');
  q.run('INSERT INTO inbound(route,seq,digest,previous,envelope,arrived_at) VALUES (?,?,?,?,?,?)', route.name,
    header.sequence, fingerprint, header.previous, serialize(item.packet), now);
  record(q, now, route, 'received', header.sequence, fingerprint);
  return null;
}

function settle(q, context, route, now) {
  let frontier = routeState(q, route);
  const receipts = [];
  const discarded = [];
  while (true) {
    const row = q.get('SELECT * FROM inbound WHERE route=? AND seq=?', route.name, frontier.head_seq + 1);
    if (!row) break;
    requireThat(row.outcome === null, 'inbox-integrity', 'Processed position is ahead of the frontier');
    const packet = savedIncoming(context, row);
    if (row.previous !== frontier.head_digest) {
      q.run('DELETE FROM inbound WHERE route=? AND seq=? AND outcome IS NULL', route.name, row.seq);
      record(q, now, route, 'chain-mismatch', row.seq, row.digest);
      discarded.push({ route: route.name, sequence: row.seq, digest: row.digest, reason: 'chain-mismatch' });
      break;
    }
    // A verified withdrawal naming this exact envelope, received before the
    // decision, prevents the posting even when the original arrived first and
    // was only buffered. The chain position still closes and advances.
    const outcome = withdrawalBlocks(q, route.name, row.seq, row.digest, now)
      ? 'withdrawn'
      : register(q, context, packet, now);
    const proof = makeConfirmation(context, packet, row.arrived_at, now, outcome);
    const written = q.run(`UPDATE inbound SET outcome=?,receipt=?,receipt_digest=?,decided_at=?
      WHERE route=? AND seq=? AND outcome IS NULL`, outcome, serialize(proof.document), proof.fingerprint, now, route.name, row.seq);
    requireThat(written.changes === 1, 'inbox-integrity', 'Envelope was not in a pending state');
    frontier = stepRoute(q, route, frontier, { sequence: row.seq, digest: row.digest });
    record(q, now, route, 'decided', row.seq, row.digest, { evidence: proof.fingerprint, outcome });
    receipts.push(proof.document);
  }
  return { receipts, discarded, through: frontier.head_seq };
}

export function importIncoming(db, context, raw, now) {
  const items = readBundle(context, raw, 'envelopes', authenticateEnvelope, item => item.header);
  return db.write(now, q => {
    const proofs = new Map();
    const discarded = [];
    for (const item of items) {
      const previous = acceptPosition(q, item, now);
      if (previous?.receipt) {
        const receipt = savedConfirmation(context, previous);
        proofs.set(`${previous.route}/${previous.seq}`, receipt);
      } else {
        const resolved = settle(q, context, item.route, now);
        for (const receipt of resolved.receipts) proofs.set(`${receipt.body.route}/${receipt.body.sequence}`, receipt);
        discarded.push(...resolved.discarded);
      }
    }
    const buffered = items.filter(item => q.get('SELECT 1 FROM inbound WHERE route=? AND seq=? AND outcome IS NULL',
      item.route.name, item.header.sequence)).map(item => ({ route: item.route.name, sequence: item.header.sequence }));
    // A single input can close a gap and release previously buffered items. If the
    // direct response is full, all remaining receipts are available by sequence.
    const receipts = [...proofs.values()];
    return { buffered, discarded, moreConfirmations: receipts.length > MAX_ITEMS,
      confirmations: bundle(context.trusted.document.network, 'confirmations', receipts.slice(0, MAX_ITEMS)) };
  });
}

export function exportConfirmations(db, context, name, after, limit) {
  const route = routeFor(context, name, 'receiver');
  int(after, 'starting sequence');
  int(limit, 'confirmation limit', 1, MAX_ITEMS);
  return db.read(q => {
    const filter = 'FROM inbound WHERE route=? AND seq>? AND receipt IS NOT NULL ORDER BY seq';
    const rows = q.all(`SELECT * ${filter} LIMIT ?`, route.name, after, limit + 1);
    const hasMore = rows.length > limit;
    if (hasMore) rows.pop();
    const proofs = rows.map(row => savedConfirmation(context, row));
    return { confirmations: bundle(context.trusted.document.network, 'confirmations', proofs),
      next: rows.at(-1)?.seq ?? after, hasMore };
  });
}

export function intakeStatus(q, context, route, rawSequence) {
  const seq = int(rawSequence, 'sequence', 1);
  const row = q.get('SELECT * FROM inbound WHERE route=? AND seq=?', route.name, seq);
  if (!row) return null;
  savedIncoming(context, row);
  const confirmation = row.receipt ? savedConfirmation(context, row) : null;
  return { route: route.name, sequence: seq, digest: row.digest, arrivedAt: row.arrived_at,
    outcome: confirmation?.body.outcome ?? 'waiting-for-predecessor', decidedAt: confirmation?.body.decidedAt ?? null };
}
