import { digest, digestId, GENESIS, int, requireThat } from '../contract/value.js';

const DOMAIN = 'visit-exchange.audit.v1';
const MAX_PAGE = 128;

function eventDigest(row) {
  return digest([DOMAIN, row.number, row.at, row.route, row.event, row.seq, row.envelope,
    row.evidence, row.outcome, row.previous]);
}

export function record(q, at, route, event, seq, envelope, options = {}) {
  const tail = q.get('SELECT number,digest FROM audit ORDER BY number DESC LIMIT 1');
  const row = {
    number: (tail?.number ?? 0) + 1, at, route: route.name, event, seq, envelope,
    evidence: options.evidence ?? null, outcome: options.outcome ?? null, previous: tail?.digest ?? GENESIS,
  };
  q.run('INSERT INTO audit VALUES (?,?,?,?,?,?,?,?,?,?)', row.number, row.at, row.route, row.event, row.seq,
    row.envelope, row.evidence, row.outcome, row.previous, eventDigest(row));
}

export function auditPage(q, after, limit, route = null) {
  int(after, 'audit starting position');
  int(limit, 'audit page size', 1, MAX_PAGE);
  const rows = route === null
    ? q.all('SELECT * FROM audit WHERE number>? ORDER BY number LIMIT ?', after, limit + 1)
    : q.all('SELECT * FROM audit WHERE route=? AND number>? ORDER BY number LIMIT ?', route.name, after, limit + 1);
  const hasMore = rows.length > limit;
  if (hasMore) rows.pop();
  return { events: rows, next: rows.at(-1)?.number ?? after, hasMore };
}

export function auditCheck(q, expectedHead = null) {
  if (expectedHead !== null) digestId(expectedHead, 'independent audit head');
  let previous = GENESIS;
  let number = 0;
  let at = 0;
  while (true) {
    const page = auditPage(q, number, MAX_PAGE);
    for (const row of page.events) {
      requireThat(row.number === number + 1 && row.at >= at && row.previous === previous && row.digest === eventDigest(row),
        'audit-integrity', `Audit chain failed verification at position ${row.number}`);
      previous = row.digest;
      number = row.number;
      at = row.at;
    }
    if (!page.hasMore) break;
  }
  requireThat(expectedHead === null || expectedHead === previous,
    'audit-anchor', 'Audit head does not match the independently recorded digest');
  return { events: number, head: previous };
}

function checkReference(q, row) {
  switch (row.event) {
    case 'queued': {
      const sent = q.get('SELECT digest, sent_at FROM outgoing WHERE route=? AND seq=?', row.route, row.seq);
      return sent?.digest === row.envelope && sent.sent_at === row.at && row.evidence === null && row.outcome === null;
    }
    case 'confirmed': {
      const confirmed = q.get(`SELECT o.digest AS envelope, c.digest AS confirmation, c.learned_at, c.outcome
        FROM confirmations c JOIN outgoing o USING(route, seq) WHERE c.route=? AND c.seq=?`, row.route, row.seq);
      return confirmed?.envelope === row.envelope && confirmed.confirmation === row.evidence &&
        confirmed.learned_at === row.at && confirmed.outcome === row.outcome;
    }
    case 'received': {
      const accepted = q.get('SELECT arrived_at FROM inbound WHERE route=? AND seq=? AND digest=?', row.route, row.seq, row.envelope);
      const discarded = q.get(`SELECT 1 FROM audit WHERE route=? AND seq=? AND envelope=? AND event='chain-mismatch'
        AND number>?`, row.route, row.seq, row.envelope, row.number);
      return (accepted?.arrived_at === row.at || !!discarded) && row.evidence === null && row.outcome === null;
    }
    case 'chain-mismatch': {
      const received = q.get(`SELECT 1 FROM audit WHERE route=? AND seq=? AND envelope=? AND event='received'
        AND number<?`, row.route, row.seq, row.envelope, row.number);
      return !!received && row.evidence === null && row.outcome === null;
    }
    case 'decided': {
      const settled = q.get('SELECT digest, receipt_digest, decided_at, outcome FROM inbound WHERE route=? AND seq=?', row.route, row.seq);
      return settled?.digest === row.envelope && settled.receipt_digest === row.evidence &&
        settled.decided_at === row.at && settled.outcome === row.outcome;
    }
    case 'withdrawal-issued': {
      const withdrawal = q.get('SELECT digest, envelope, requested_at FROM withdrawals WHERE route=? AND seq=?', row.route, row.seq);
      return withdrawal?.envelope === row.envelope && withdrawal.digest === row.evidence &&
        withdrawal.requested_at === row.at && row.evidence !== null && row.outcome === null;
    }
    case 'withdrawal-confirmed': {
      const withdrawal = q.get(`SELECT w.envelope AS envelope, w.receipt_digest AS receipt, w.learned_at AS learned,
        w.decision AS decision FROM withdrawals w WHERE w.route=? AND w.seq=?`, row.route, row.seq);
      return withdrawal?.envelope === row.envelope && withdrawal.receipt === row.evidence &&
        withdrawal.learned === row.at && withdrawal.decision === row.outcome;
    }
    case 'withdrawal-received': {
      const request = q.get('SELECT digest, envelope, received_at FROM withdrawal_requests WHERE route=? AND seq=?', row.route, row.seq);
      return request?.envelope === row.envelope && request.digest === row.evidence &&
        request.received_at === row.at && row.outcome === null;
    }
    case 'withdrawal-decided': {
      const request = q.get('SELECT receipt_digest, decided_at, status FROM withdrawal_requests WHERE route=? AND seq=?', row.route, row.seq);
      return request?.receipt_digest === row.evidence && request.decided_at === row.at &&
        request.status === row.outcome;
    }
    default:
      return false;
  }
}

export function verifyAuditLedger(q, expectedHead) {
  const summary = auditCheck(q, expectedHead);
  let cursor = 0;
  while (true) {
    const page = auditPage(q, cursor, MAX_PAGE);
    for (const row of page.events) {
      requireThat(checkReference(q, row), 'audit-reference', `Audit event ${row.number} has no matching transaction`);
    }
    if (!page.hasMore) return summary;
    cursor = page.next;
  }
}
