import { routeFor } from '../contract/directory.js';
import { boundedTime, int, requireThat } from '../contract/value.js';
import { routeState } from '../storage/database.js';

const PAGE_LIMIT = 128;

function reason(row, now) {
  if (row.outcome !== null) return 'confirmed';
  if (now >= row.expires_at) return 'expired-unconfirmed';
  return 'awaiting-confirmation';
}

function summary(q, route, now) {
  const aggregate = q.get(`SELECT count(*) AS unconfirmed,
    count(CASE WHEN o.expires_at<=? THEN 1 END) AS expired,
    min(o.seq) AS first_waiting, min(o.expires_at) AS first_deadline
    FROM outgoing o LEFT JOIN confirmations c USING(route, seq)
    WHERE o.route=? AND c.seq IS NULL`, now, route.name);
  return {
    unconfirmed: aggregate.unconfirmed,
    expiredUnconfirmed: aggregate.expired,
    firstWaitingSequence: aggregate.first_waiting,
    nextUnconfirmedDeadline: aggregate.first_deadline,
  };
}

function selected(q, route, after, limit) {
  return q.all(`SELECT o.seq, o.digest, o.sent_at, o.expires_at, c.outcome, c.learned_at
    FROM outgoing o LEFT JOIN confirmations c USING(route, seq)
    WHERE o.route=? AND o.seq>? ORDER BY o.seq LIMIT ?`, route.name, after, limit);
}

function describe(row, now, withdrawal) {
  return {
    sequence: row.seq,
    envelope: row.digest,
    sentAt: row.sent_at,
    expiresAt: row.expires_at,
    status: reason(row, now),
    receiverOutcome: row.outcome,
    acknowledgementLearnedAt: row.learned_at,
    // Even an expired item must reach the receiver to close a chain gap.
    retransmit: row.outcome === null,
    // The position stays on the todo until its envelope receipt arrives; the
    // withdrawal annotation tells the successor a recall is already in flight.
    withdrawal: withdrawal ?? null,
  };
}

export function inspectDispatchQueue(db, context, routeName, after, limit, now) {
  const route = routeFor(context, routeName, 'sender');
  int(after, 'queue cursor');
  int(limit, 'queue page size', 1, PAGE_LIMIT);
  boundedTime(now, 'queue query time');
  return db.read(q => {
    const clock = q.get('SELECT write_clock FROM identity WHERE singleton=1').write_clock;
    requireThat(now >= clock, 'clock-regressed', 'Queue query time is behind the recorded station time');
    const state = routeState(q, route);
    const counts = summary(q, route, now);
    const rows = selected(q, route, after, limit + 1);
    const hasMore = rows.length > limit;
    if (hasMore) rows.pop();
    const withdrawals = new Map(q.all(`SELECT seq, decision, receipt_digest, requested_at, learned_at
      FROM withdrawals WHERE route=?`, route.name).map(row => [row.seq, {
        state: row.receipt_digest === null ? 'requested' : 'acknowledged',
        status: row.decision,
        requestedAt: row.requested_at,
        receiptLearnedAt: row.learned_at,
      }]));
    return {
      route: route.name,
      at: now,
      sentThrough: state.head_seq,
      confirmedThrough: state.confirmed_seq,
      availableSlots: route.maxOpen - (state.head_seq - state.confirmed_seq),
      ...counts,
      positions: rows.map(row => describe(row, now, withdrawals.get(row.seq))),
      next: rows.at(-1)?.seq ?? after,
      hasMore,
    };
  });
}
