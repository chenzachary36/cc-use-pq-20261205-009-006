import { routeFor, routeView } from '../contract/directory.js';
import { parse, requireThat, serialize, int } from '../contract/value.js';
import { record } from '../storage/audit.js';
import { bundle, MAX_ITEMS, readBundle } from '../transport/bundle.js';
import {
  authenticateWithdrawal, authenticateWithdrawalReceipt, bindWithdrawalReceipt,
  makeWithdrawal, makeWithdrawalReceipt,
} from '../transport/withdraw.js';
import { storedEnvelope } from './dispatch.js';

const MAX_WITHDRAWAL = 8192;
const MAX_WITHDRAWAL_RECEIPT = 4096;

// A verified, in-time withdrawal naming this exact envelope digest blocks the
// ordinary posting decision at settlement. The received-at bound keeps a later
// withdrawal (already-applied case) from rewriting an earlier decision during
// ledger replay.
export function withdrawalBlocks(q, routeName, sequence, digest, at = null) {
  const row = q.get('SELECT envelope, received_at FROM withdrawal_requests WHERE route=? AND seq=?',
    routeName, sequence);
  if (!row || row.envelope !== digest) return false;
  if (at !== null && row.received_at > at) return false;
  return true;
}

function storedWithdrawal(context, row, side) {
  const item = authenticateWithdrawal(context, parse(row.document, 'stored withdrawal', MAX_WITHDRAWAL), side);
  // The document fingerprint binding proves the signed bytes are exactly those
  // stored; the row columns are then checked against the authenticated body.
  requireThat(item.fingerprint === row.digest && item.body.route === row.route &&
    item.body.sequence === row.seq && item.body.envelope === row.envelope &&
    item.body.operation === row.operation && item.body.reason === row.reason,
    'withdrawal-integrity', 'Stored withdrawal no longer matches its recorded request');
  return item;
}

// Whether the withdrawal was actually recorded before the position was decided,
// using the append-only audit order so equal clock ticks cannot misorder facts.
export function withdrawalPrecededDecision(q, routeName, sequence, digest) {
  const request = q.get('SELECT 1 FROM withdrawal_requests WHERE route=? AND seq=? AND envelope=?',
    routeName, sequence, digest);
  if (!request) return false;
  const received = q.get(`SELECT number FROM audit WHERE route=? AND seq=? AND event='withdrawal-received'
    AND envelope=? ORDER BY number LIMIT 1`, routeName, sequence, digest);
  const decided = q.get(`SELECT number FROM audit WHERE route=? AND seq=? AND event='decided'
    AND envelope=? ORDER BY number LIMIT 1`, routeName, sequence, digest);
  return !!received && !!decided && received.number < decided.number;
}

function storedWithdrawalReceipt(context, row, side) {
  const receipt = authenticateWithdrawalReceipt(context,
    parse(row.receipt, 'stored withdrawal receipt', MAX_WITHDRAWAL_RECEIPT), side);
  requireThat(receipt.fingerprint === row.receipt_digest && receipt.body.status === row.decision,
    'withdrawal-receipt-integrity', 'Stored withdrawal receipt no longer matches the recorded decision');
  return receipt;
}

// Sender side: create the signed withdrawal for one explicitly dispatched
// envelope. The operation id makes a retry return the same document; a position
// can only carry one withdrawal so the target scope stays unambiguous.
export function withdrawRequest(db, context, raw, now) {
  const route = routeFor(context, raw.route, 'sender');
  const operation = raw.operation;
  const sequence = int(raw.sequence, 'withdrawal sequence', 1);
  const reason = raw.reason ?? 'sender-withdrawal';
  return db.write(now, q => {
    const out = q.get('SELECT * FROM outgoing WHERE route=? AND seq=?', route.name, sequence);
    requireThat(out, 'unknown-sequence',
      'Withdrawal targets a sealed dispatch that this sending station did not record');
    const envelope = storedEnvelope(context, out);
    const priorOperation = q.get('SELECT * FROM withdrawals WHERE route=? AND operation=?',
      route.name, operation);
    if (priorOperation) {
      requireThat(priorOperation.seq === sequence && priorOperation.envelope === out.digest,
        'operation-conflict', 'Withdrawal operation already identifies a different sealed item');
      storedWithdrawal(context, priorOperation, 'sender');
      return {
        route: route.name, sequence, envelope: out.digest, operation,
        digest: priorOperation.digest, duplicate: true,
      };
    }
    const priorTarget = q.get('SELECT operation FROM withdrawals WHERE route=? AND seq=?',
      route.name, sequence);
    requireThat(!priorTarget, 'withdrawal-exists',
      'This sealed position already has a withdrawal on record');
    const made = makeWithdrawal(context, route, {
      sequence, envelope: envelope.fingerprint, operation, reason, requestedAt: now,
    });
    q.run(`INSERT INTO withdrawals(route,seq,digest,envelope,document,operation,reason,requested_at)
      VALUES (?,?,?,?,?,?,?,?)`, route.name, sequence, made.fingerprint, envelope.fingerprint,
      serialize(made.document), operation, reason, now);
    record(q, now, route, 'withdrawal-issued', sequence, envelope.fingerprint,
      { evidence: made.fingerprint });
    return {
      route: route.name, sequence, envelope: envelope.fingerprint, operation,
      digest: made.fingerprint, duplicate: false,
    };
  });
}

// Sender side: export the signed withdrawal documents so they can be carried to
// the receiving station. Pagination follows sequence order.
export function exportWithdrawals(db, context, name, after = 0, limit = 32) {
  const route = routeFor(context, name, 'sender');
  int(limit, 'export limit', 1, MAX_ITEMS);
  int(after, 'sequence cursor');
  return db.read(q => {
    const rows = q.all('SELECT * FROM withdrawals WHERE route=? AND seq>? ORDER BY seq LIMIT ?',
      route.name, after, limit);
    const packets = rows.map(row => storedWithdrawal(context, row, 'sender').document);
    return bundle(context.trusted.document.network, 'withdrawals', packets);
  });
}

function adoption(q, routeName, sequence, outcome) {
  if (outcome !== 'applied') return { targetOutcome: outcome, adoptedRevision: null, adoptedChecksum: null };
  const notice = q.get('SELECT revision, checksum FROM notices WHERE route=? AND seq=?', routeName, sequence);
  requireThat(notice, 'notice-integrity', 'Applied position is missing its recorded notice');
  return { targetOutcome: 'applied', adoptedRevision: notice.revision, adoptedChecksum: notice.checksum };
}

function recognizeWithdrawal(q, context, item, now) {
  const { body, route, fingerprint } = item;
  const old = q.get('SELECT * FROM withdrawal_requests WHERE route=? AND seq=?', route.name, body.sequence);
  if (old) {
    requireThat(old.digest === fingerprint, 'withdrawal-conflict',
      'A different withdrawal was already recorded for this sealed position');
    const receipt = authenticateWithdrawalReceipt(context,
      parse(old.receipt, 'stored withdrawal receipt', MAX_WITHDRAWAL_RECEIPT), 'receiver');
    requireThat(receipt.fingerprint === old.receipt_digest && receipt.body.status === old.status,
      'withdrawal-receipt-integrity', 'Stored withdrawal receipt does not match the recorded decision');
    return { receiptDocument: receipt.document, status: old.status, duplicate: true };
  }
  const sameOperation = q.get('SELECT seq, digest FROM withdrawal_requests WHERE route=? AND operation=?',
    route.name, body.operation);
  requireThat(!sameOperation || sameOperation.digest === fingerprint, 'withdrawal-operation-conflict',
    'Withdrawal operation already identifies a different request');

  const inbound = q.get('SELECT outcome, digest FROM inbound WHERE route=? AND seq=?',
    route.name, body.sequence);
  let status;
  let decision;
  if (inbound && inbound.digest !== body.envelope) {
    // The withdrawal names a different sealed digest at this position; it cannot
    // scope the envelope actually held here.
    status = 'target-conflict';
    decision = { status, targetOutcome: inbound.outcome ?? null };
  } else if (!inbound || inbound.outcome === null) {
    // Original has not arrived, or is only in the out-of-order buffer waiting
    // for predecessors: the withdrawal is recorded and will block posting.
    status = 'blocking';
    decision = { status };
  } else if (inbound.outcome === 'applied') {
    // The acceptance fact already happened; the withdrawal cannot rewrite it.
    status = 'already-applied';
    decision = { status, ...adoption(q, route.name, body.sequence, 'applied') };
  } else if (inbound.outcome === 'withdrawn') {
    status = 'withdrawn';
    decision = { status, targetOutcome: 'withdrawn' };
  } else {
    status = 'already-decided';
    decision = { status, ...adoption(q, route.name, body.sequence, inbound.outcome) };
  }

  const proof = makeWithdrawalReceipt(context, item, {
    receivedAt: now, decidedAt: now, ...decision,
  });
  q.run(`INSERT INTO withdrawal_requests(route,seq,digest,envelope,document,operation,reason,
      received_at,status,receipt,receipt_digest,decided_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
    route.name, body.sequence, fingerprint, body.envelope, serialize(item.document),
    body.operation, body.reason, now, status, serialize(proof.document), proof.fingerprint, now);
  record(q, now, route, 'withdrawal-received', body.sequence, body.envelope, { evidence: fingerprint });
  record(q, now, route, 'withdrawal-decided', body.sequence, body.envelope,
    { evidence: proof.fingerprint, outcome: status });
  return { receiptDocument: proof.document, status, duplicate: false };
}

// Receiver side: authenticate and record sender withdrawals, returning one
// signed withdrawal receipt per document. Re-delivery returns the original
// receipt byte-for-byte.
export function importWithdrawals(db, context, raw, now) {
  const items = readBundle(context, raw, 'withdrawals', authenticateWithdrawal, item => item.body);
  return db.write(now, q => {
    const receipts = [];
    const meta = [];
    for (const item of items) {
      const result = recognizeWithdrawal(q, context, item, now);
      receipts.push(result.receiptDocument);
      meta.push({
        route: item.route.name, sequence: item.body.sequence,
        status: result.status, duplicate: result.duplicate,
      });
    }
    return {
      withdrawals: meta,
      withdrawalReceipts: bundle(context.trusted.document.network, 'withdrawal-receipts', receipts),
    };
  });
}

// Sender side: register receiver-signed withdrawal receipts against the local
// withdrawal records.
export function importWithdrawalReceipts(db, context, raw, now) {
  const items = readBundle(context, raw, 'withdrawal-receipts',
    authenticateWithdrawalReceipt, item => item.body);
  return db.write(now, q => {
    const receipts = [];
    for (const item of items) {
      const { route, body } = item;
      const row = q.get('SELECT * FROM withdrawals WHERE route=? AND seq=?', route.name, body.sequence);
      requireThat(row, 'unknown-withdrawal', 'Withdrawal receipt is for a withdrawal this station never sent');
      const withdrawal = storedWithdrawal(context, row, 'sender');
      bindWithdrawalReceipt(item, withdrawal, now);
      if (row.receipt) {
        const stored = storedWithdrawalReceipt(context, row, 'sender');
        requireThat(stored.fingerprint === item.fingerprint, 'withdrawal-receipt-conflict',
          'A different withdrawal receipt was already recorded for this withdrawal');
        receipts.push({ route: route.name, sequence: body.sequence, status: row.decision, duplicate: true });
        continue;
      }
      q.run(`UPDATE withdrawals SET receipt=?, receipt_digest=?, learned_at=?, decision=?
        WHERE route=? AND seq=?`, serialize(item.document), item.fingerprint, now, body.status,
        route.name, body.sequence);
      record(q, now, route, 'withdrawal-confirmed', body.sequence, row.envelope,
        { evidence: item.fingerprint, outcome: body.status });
      receipts.push({ route: route.name, sequence: body.sequence, status: body.status, duplicate: false });
    }
    return { receipts };
  });
}

// Receiver side: page the signed withdrawal receipts so a lost return package
// can be recovered without another withdrawal.
export function exportWithdrawalReceipts(db, context, name, after = 0, limit = 32) {
  const route = routeFor(context, name, 'receiver');
  int(after, 'starting sequence');
  int(limit, 'withdrawal receipt limit', 1, MAX_ITEMS);
  return db.read(q => {
    const rows = q.all(`SELECT * FROM withdrawal_requests WHERE route=? AND seq>? AND receipt IS NOT NULL
      ORDER BY seq LIMIT ?`, route.name, after, limit + 1);
    const hasMore = rows.length > limit;
    if (hasMore) rows.pop();
    const proofs = rows.map(row => {
      const receipt = authenticateWithdrawalReceipt(context,
        parse(row.receipt, 'stored withdrawal receipt', MAX_WITHDRAWAL_RECEIPT), 'receiver');
      requireThat(receipt.fingerprint === row.receipt_digest, 'withdrawal-receipt-integrity',
        'Stored withdrawal receipt does not match its recorded digest');
      return receipt.document;
    });
    return {
      withdrawalReceipts: bundle(context.trusted.document.network, 'withdrawal-receipts', proofs),
      next: rows.at(-1)?.seq ?? after, hasMore,
    };
  });
}

function senderWithdrawalView(q, context, route, sequence) {
  const row = q.get('SELECT * FROM withdrawals WHERE route=? AND seq=?', route.name, sequence);
  if (!row) return null;
  const withdrawal = storedWithdrawal(context, row, 'sender');
  const confirmation = q.get('SELECT outcome FROM confirmations WHERE route=? AND seq=?',
    route.name, sequence);
  let receipt = null;
  if (row.receipt) {
    const checked = storedWithdrawalReceipt(context, row, 'sender');
    bindWithdrawalReceipt(checked, withdrawal, row.learned_at);
    receipt = {
      digest: row.receipt_digest, status: row.decision, learnedAt: row.learned_at,
      receivedAt: checked.body.receivedAt, decidedAt: checked.body.decidedAt,
      targetOutcome: checked.body.targetOutcome, adoptedRevision: checked.body.adoptedRevision,
      adoptedChecksum: checked.body.adoptedChecksum,
    };
  }
  return {
    route: route.name, side: 'sender', sequence,
    envelope: row.envelope, operation: row.operation, reason: row.reason,
    requestedAt: row.requested_at, withdrawalDigest: row.digest,
    receipt,
    target: { envelope: row.envelope, confirmedOutcome: confirmation?.outcome ?? null },
  };
}

function receiverWithdrawalView(q, context, route, sequence) {
  const row = q.get('SELECT * FROM withdrawal_requests WHERE route=? AND seq=?', route.name, sequence);
  if (!row) return null;
  const withdrawal = storedWithdrawal(context, row, 'receiver');
  const receipt = authenticateWithdrawalReceipt(context,
    parse(row.receipt, 'stored withdrawal receipt', MAX_WITHDRAWAL_RECEIPT), 'receiver');
  requireThat(receipt.fingerprint === row.receipt_digest && receipt.body.status === row.status,
    'withdrawal-receipt-integrity', 'Stored withdrawal receipt does not match the recorded decision');
  const inbound = q.get('SELECT outcome, digest FROM inbound WHERE route=? AND seq=?',
    route.name, sequence);
  const targetOutcome = !inbound ? 'not-received' : (inbound.outcome ?? 'waiting-for-predecessor');
  return {
    route: route.name, side: 'receiver', sequence,
    envelope: row.envelope, operation: row.operation, reason: row.reason,
    receivedAt: row.received_at, withdrawalDigest: row.digest,
    receipt: {
      digest: row.receipt_digest, status: row.status, decidedAt: row.decided_at,
      receivedAt: receipt.body.receivedAt, targetOutcome: receipt.body.targetOutcome,
      adoptedRevision: receipt.body.adoptedRevision, adoptedChecksum: receipt.body.adoptedChecksum,
    },
    target: { envelope: row.envelope, heldDigest: inbound?.digest ?? null, outcome: targetOutcome },
    withdrawalDocument: withdrawal.document,
  };
}

export function inspectWithdrawal(db, context, rawName, rawSequence) {
  const route = routeView(context, rawName);
  const sequence = int(rawSequence, 'withdrawal sequence', 1);
  return db.read(q => route.sender === context.local.name
    ? senderWithdrawalView(q, context, route, sequence)
    : receiverWithdrawalView(q, context, route, sequence));
}
