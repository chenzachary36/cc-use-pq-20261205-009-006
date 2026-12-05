import { routeView } from '../contract/directory.js';
import { GENESIS, requireThat } from '../contract/value.js';
import { auditPage, verifyAuditLedger } from '../storage/audit.js';
import { routeState } from '../storage/database.js';
import { dispatchStatus } from './dispatch.js';
import { intakeStatus } from './intake.js';
import { reconcileReceiver, reconcileSender } from './reconcile.js';

function senderView(q, route, state) {
  const tail = q.get('SELECT seq,digest FROM outgoing WHERE route=? ORDER BY seq DESC LIMIT 1', route.name);
  requireThat((tail?.seq ?? 0) === state.head_seq && (tail?.digest ?? GENESIS) === state.head_digest,
    'outbox-integrity', 'Send frontier differs from the last queued envelope');
  const counts = q.get(`SELECT count(*) AS total, count(c.seq) AS confirmed,
    min(CASE WHEN c.seq IS NULL THEN o.seq END) AS firstMissing
    FROM outgoing o LEFT JOIN confirmations c ON c.route=o.route AND c.seq=o.seq WHERE o.route=?`, route.name);
  const expected = counts.firstMissing === null ? state.head_seq : counts.firstMissing - 1;
  requireThat(counts.total === state.head_seq && expected === state.confirmed_seq,
    'outbox-integrity', 'Dispatch positions or confirmation frontier are inconsistent');
  return {
    sentThrough: state.head_seq, confirmedThrough: state.confirmed_seq,
    unconfirmed: counts.total - counts.confirmed, sendCapacity: route.maxOpen - (state.head_seq - state.confirmed_seq),
    head: state.head_digest,
  };
}

function receiverView(q, route, state) {
  const outcomes = q.all(`SELECT outcome, count(*) AS count FROM inbound WHERE route=? AND outcome IS NOT NULL
    GROUP BY outcome ORDER BY outcome`, route.name);
  const completed = outcomes.reduce((total, item) => total + item.count, 0);
  const tail = q.get('SELECT seq,digest FROM inbound WHERE route=? AND outcome IS NOT NULL ORDER BY seq DESC LIMIT 1', route.name);
  requireThat(completed === state.head_seq && (tail?.seq ?? 0) === state.head_seq &&
    (tail?.digest ?? GENESIS) === state.head_digest, 'inbox-integrity', 'Receive frontier differs from the decided history');
  const waiting = q.all('SELECT seq AS sequence,digest FROM inbound WHERE route=? AND outcome IS NULL ORDER BY seq', route.name);
  requireThat(waiting.every(item => item.sequence > state.head_seq + 1 && item.sequence - state.head_seq <= route.maxGap + 1),
    'inbox-integrity', 'Pending positions do not fit the receive window');
  return { processedThrough: state.head_seq, head: state.head_digest, waiting, outcomes };
}

export function inspectRoute(db, context, rawName) {
  const route = routeView(context, rawName);
  return db.read(q => {
    const state = routeState(q, route);
    const result = state.side === 'sender' ? senderView(q, route, state) : receiverView(q, route, state);
    return { route: route.name, side: state.side, ...result };
  });
}

export function inspectPosition(db, context, rawName, sequence) {
  const route = routeView(context, rawName);
  return db.read(q => route.sender === context.local.name
    ? dispatchStatus(q, context, route, sequence)
    : intakeStatus(q, context, route, sequence));
}

export function localAudit(db, context, rawName, after, limit) {
  const route = rawName === null ? null : routeView(context, rawName);
  return db.read(q => auditPage(q, after, limit, route));
}

export function verifyLedger(db, context, evidenceAnchor) {
  return db.read(q => {
    const audit = verifyAuditLedger(q, evidenceAnchor);
    const localRoutes = [...context.trusted.routes.values()]
      .filter(route => [route.sender, route.receiver].includes(context.local.name));
    const totals = [];
    for (const route of localRoutes) {
      const state = routeState(q, route);
      if (state.side === 'sender') {
        senderView(q, route, state);
        totals.push(reconcileSender(q, context, route, state));
      } else {
        receiverView(q, route, state);
        totals.push(reconcileReceiver(q, context, route, state));
      }
    }
    return { station: context.local.name, audit, totals };
  });
}
