import { allowed, disposition } from '../contract/notice.js';
import { digest, GENESIS, parse, requireThat, serialize } from '../contract/value.js';
import { authenticateConfirmation, bindConfirmation } from '../transport/confirm.js';
import { authenticateEnvelope, enforceArrival, unsealNotice } from '../transport/seal.js';
import {
  authenticateWithdrawal, authenticateWithdrawalReceipt, bindWithdrawalReceipt,
} from '../transport/withdraw.js';
import { readyNotice } from './register.js';
import { withdrawalPrecededDecision } from './withdrawal.js';

const PAGE = 64;
const ENVELOPE_SIZE = 10_000;
const RECEIPT_SIZE = 4096;
const WITHDRAWAL_SIZE = 8192;

function authenticateStored(context, route, row, side) {
  const item = authenticateEnvelope(context, parse(row.envelope, 'stored envelope', ENVELOPE_SIZE), side);
  requireThat(item.fingerprint === row.digest && item.route.name === route.name && item.header.sequence === row.seq,
    'ledger-binding', 'Stored envelope is not bound to its recorded position');
  return item;
}

function requireDispatchEvent(q, route, row, event, at, evidence = null) {
  const { count } = q.get(`SELECT count(*) AS count FROM audit WHERE route=? AND seq=? AND envelope=?
    AND event=? AND at=? AND evidence IS ?`, route.name, row.seq, row.digest, event, at, evidence);
  // A quarantined proposal may be retransmitted. A live item must have at least one admission.
  const matches = event === 'received' ? count >= 1 : count === 1;
  requireThat(matches, 'ledger-event', `Position ${row.seq} is missing its expected ${event} evidence`);
}

function checkSendRow(q, context, route, row, chain) {
  const item = authenticateStored(context, route, row, 'sender');
  const { header } = item;
  requireThat(header.previous === chain && header.issuedAt === row.sent_at && header.expiresAt === row.expires_at,
    'ledger-chain', 'Queued envelope does not extend the sender chain');
  const entry = unsealNotice(context, item);
  requireThat(digest(entry) === row.entry_digest && allowed(route, entry) && entry.observedAt <= row.sent_at,
    'ledger-dispatch', 'Queued content differs from the original dispatch');
  requireDispatchEvent(q, route, row, 'queued', row.sent_at);
  const recorded = q.get('SELECT * FROM confirmations WHERE route=? AND seq=?', route.name, row.seq);
  if (recorded) {
    const receipt = authenticateConfirmation(context, parse(recorded.document, 'stored confirmation', RECEIPT_SIZE));
    bindConfirmation(receipt, header, item.fingerprint, recorded.learned_at);
    requireThat(receipt.fingerprint === recorded.digest && receipt.body.outcome === recorded.outcome,
      'ledger-confirmation', 'A recorded acknowledgement no longer matches its signed evidence');
    requireDispatchEvent(q, route, row, 'confirmed', recorded.learned_at, receipt.fingerprint);
  }
  return { head: item.fingerprint, hasReceipt: !!recorded };
}

export function reconcileSender(q, context, route, stored) {
  let head = GENESIS;
  let sequence = 0;
  let contiguous = 0;
  let confirmed = 0;
  while (sequence < stored.head_seq) {
    const rows = q.all('SELECT * FROM outgoing WHERE route=? AND seq>? ORDER BY seq LIMIT ?', route.name, sequence, PAGE);
    requireThat(rows.length > 0, 'ledger-chain', 'Sender chain ends before its stored frontier');
    for (const row of rows) {
      requireThat(row.seq === sequence + 1, 'ledger-chain', 'Sender chain skips a dispatch');
      const checked = checkSendRow(q, context, route, row, head);
      head = checked.head;
      sequence = row.seq;
      if (checked.hasReceipt) {
        confirmed += 1;
        if (contiguous === sequence - 1) contiguous = sequence;
      }
    }
  }
  requireThat(sequence === stored.head_seq && head === stored.head_digest && contiguous === stored.confirmed_seq,
    'ledger-frontier', 'Rebuilt sender frontier differs from the stored frontier');
  return { route: route.name, committedPositions: sequence, confirmed, confirmedThrough: contiguous,
    withdrawals: reconcileSenderWithdrawals(q, context, route) };
}

function reconcileSenderWithdrawals(q, context, route) {
  const rows = q.all('SELECT * FROM withdrawals WHERE route=? ORDER BY seq', route.name);
  for (const row of rows) {
    const doc = authenticateWithdrawal(context, parse(row.document, 'stored withdrawal', WITHDRAWAL_SIZE), 'sender');
    requireThat(doc.fingerprint === row.digest && doc.body.route === route.name &&
      doc.body.sequence === row.seq && doc.body.envelope === row.envelope &&
      doc.body.operation === row.operation && doc.body.reason === row.reason &&
      doc.body.requestedAt === row.requested_at,
    'ledger-withdrawal', 'A stored withdrawal no longer matches its signed document');
    requireDispatchEvent(q, route, { seq: row.seq, digest: row.envelope },
      'withdrawal-issued', row.requested_at, doc.fingerprint);
    if (row.receipt) {
      const receipt = authenticateWithdrawalReceipt(context,
        parse(row.receipt, 'stored withdrawal receipt', RECEIPT_SIZE), 'sender');
      requireThat(receipt.fingerprint === row.receipt_digest && receipt.body.status === row.decision,
        'ledger-withdrawal', 'A recorded withdrawal receipt no longer matches its signed document');
      bindWithdrawalReceipt(receipt, doc, row.learned_at);
      requireDispatchEvent(q, route, { seq: row.seq, digest: row.envelope },
        'withdrawal-confirmed', row.learned_at, receipt.fingerprint);
    }
  }
  return rows.length;
}

function reconcileReceiverWithdrawals(q, context, route) {
  const rows = q.all('SELECT * FROM withdrawal_requests WHERE route=? ORDER BY seq', route.name);
  for (const row of rows) {
    const doc = authenticateWithdrawal(context, parse(row.document, 'stored withdrawal', WITHDRAWAL_SIZE), 'receiver');
    requireThat(doc.fingerprint === row.digest && doc.body.route === route.name &&
      doc.body.sequence === row.seq && doc.body.envelope === row.envelope &&
      doc.body.operation === row.operation && doc.body.reason === row.reason &&
      doc.body.requestedAt <= row.received_at + route.futureSkewMs,
    'ledger-withdrawal', 'A stored withdrawal does not match its recorded request');
    const receipt = authenticateWithdrawalReceipt(context,
      parse(row.receipt, 'stored withdrawal receipt', RECEIPT_SIZE), 'receiver');
    requireThat(receipt.fingerprint === row.receipt_digest && receipt.body.status === row.status &&
      receipt.body.receivedAt === row.received_at && receipt.body.decidedAt === row.decided_at &&
      receipt.body.withdrawal === row.digest && receipt.body.envelope === row.envelope,
    'ledger-withdrawal', 'A stored withdrawal receipt does not match the request');
    requireDispatchEvent(q, route, { seq: row.seq, digest: row.envelope },
      'withdrawal-received', row.received_at, row.digest);
    requireDispatchEvent(q, route, { seq: row.seq, digest: row.envelope },
      'withdrawal-decided', row.decided_at, row.receipt_digest);
    const inbound = q.get('SELECT outcome, digest, decided_at FROM inbound WHERE route=? AND seq=?',
      route.name, row.seq);
    if (row.status === 'already-applied') {
      requireThat(inbound?.outcome === 'applied', 'ledger-withdrawal',
        'An already-applied withdrawal receipt lacks an applied intake position');
    }
    if (row.status === 'withdrawn' || inbound?.outcome === 'withdrawn') {
      requireThat(inbound?.outcome === 'withdrawn' && inbound.digest === row.envelope &&
        row.received_at <= inbound.decided_at, 'ledger-withdrawal',
        'A withdrawn position lacks a matching in-time withdrawal request');
    }
  }
  // Every terminal 'withdrawn' position must be explained by a verified request.
  const withdrawn = q.all(`SELECT w.seq AS seq, w.digest AS digest, i.decided_at AS decided_at
    FROM inbound i JOIN withdrawal_requests w ON w.route=i.route AND w.seq=i.seq
    WHERE i.route=? AND i.outcome='withdrawn' AND w.envelope=i.digest
      AND w.received_at <= i.decided_at`, route.name);
  const count = q.get(`SELECT count(*) AS count FROM inbound WHERE route=? AND outcome='withdrawn'`,
    route.name).count;
  requireThat(withdrawn.length === count, 'ledger-withdrawal',
    'A withdrawn intake position has no matching withdrawal evidence');
  return rows.length;
}

function replayNotice(q, context, item, now, latest) {
  // Reproduce the original intake decision, including a withdrawal that was
  // recorded before the position was decided. A later withdrawal (the
  // already-applied case) must not change the historical outcome. Audit order
  // is used so equal clock ticks cannot reverse the facts.
  if (withdrawalPrecededDecision(q, item.route.name, item.header.sequence, item.fingerprint)) {
    return { outcome: 'withdrawn' };
  }
  const admitted = readyNotice(context, item, now);
  if (!admitted.entry) return admitted;
  const { entry } = admitted;
  const decision = disposition(latest.get(entry.reference), entry);
  return { outcome: decision.code, entry, checksum: decision.checksum };
}

function compareApplied(q, route, row, decision, latest) {
  const database = q.get('SELECT * FROM notices WHERE route=? AND seq=?', route.name, row.seq);
  if (decision.outcome !== 'applied') {
    requireThat(!database, 'ledger-notice', 'An unapplied delivery appears in the local notice register');
    return;
  }
  const { entry, checksum } = decision;
  requireThat(database && database.checksum === checksum && database.reference === entry.reference &&
    database.revision === entry.revision && database.kind === entry.kind && database.classification === entry.classification &&
    database.round === entry.round && database.observed_at === entry.observedAt && database.entry === serialize(entry),
    'ledger-notice', 'An applied delivery does not match its stored notice');
  latest.set(entry.reference, { ...entry, checksum });
}

function checkReceiveRow(q, context, route, row, chain, latest) {
  const item = authenticateStored(context, route, row, 'receiver');
  requireThat(item.header.previous === chain && row.previous === chain,
    'ledger-chain', 'Processed envelope does not extend the receiver chain');
  enforceArrival(item, row.arrived_at);
  requireDispatchEvent(q, route, row, 'received', row.arrived_at);
  const receipt = authenticateConfirmation(context, parse(row.receipt, 'stored receipt', RECEIPT_SIZE), 'receiver');
  bindConfirmation(receipt, item.header, item.fingerprint, row.decided_at);
  requireThat(receipt.body.receivedAt === row.arrived_at && receipt.body.decidedAt === row.decided_at &&
    receipt.body.outcome === row.outcome && receipt.fingerprint === row.receipt_digest,
    'ledger-confirmation', 'Terminal state differs from the locally signed confirmation');
  requireDispatchEvent(q, route, row, 'decided', row.decided_at, receipt.fingerprint);
  const decision = replayNotice(q, context, item, row.decided_at, latest);
  requireThat(decision.outcome === row.outcome, 'ledger-disposition', 'Historical reason does not match the original intake facts');
  compareApplied(q, route, row, decision, latest);
  return item.fingerprint;
}

export function reconcileReceiver(q, context, route, stored) {
  const latest = new Map();
  let head = GENESIS;
  let sequence = 0;
  let lastDecision = 0;
  while (sequence < stored.head_seq) {
    const rows = q.all(`SELECT * FROM inbound WHERE route=? AND seq>? AND outcome IS NOT NULL
      ORDER BY seq LIMIT ?`, route.name, sequence, PAGE);
    requireThat(rows.length > 0, 'ledger-chain', 'Receiver chain ends before its stored frontier');
    for (const row of rows) {
      requireThat(row.seq === sequence + 1 && row.decided_at >= lastDecision,
        'ledger-chain', 'A receive sequence or terminal time is inconsistent');
      head = checkReceiveRow(q, context, route, row, head, latest);
      sequence = row.seq;
      lastDecision = row.decided_at;
    }
  }
  requireThat(sequence === stored.head_seq && head === stored.head_digest,
    'ledger-frontier', 'Rebuilt receiver frontier differs from the stored frontier');
  const pending = q.all('SELECT * FROM inbound WHERE route=? AND outcome IS NULL ORDER BY seq', route.name);
  for (const row of pending) {
    const item = authenticateStored(context, route, row, 'receiver');
    enforceArrival(item, row.arrived_at);
    requireThat(row.previous === item.header.previous && row.seq > sequence + 1 && row.seq <= sequence + route.maxGap + 1,
      'ledger-pending', 'Buffered envelope no longer fits the recorded receive gap');
    requireDispatchEvent(q, route, row, 'received', row.arrived_at);
  }
  return { route: route.name, committedPositions: sequence, pending: pending.length,
    openNotices: latest.size, withdrawals: reconcileReceiverWithdrawals(q, context, route) };
}
