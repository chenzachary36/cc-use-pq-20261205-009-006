import { sign, verify } from 'node:crypto';
import { routeFor } from '../contract/directory.js';
import {
  binary, boundedTime, choose, digest, digestId, identifier, int,
  requireThat, serialize, shape, text,
} from '../contract/value.js';
import { OUTCOMES } from './confirm.js';

// A withdrawal is a sender-signed control document that names one explicit sealed
// envelope (route + sequence + envelope fingerprint). It never consumes a chain
// position and never deletes the dispatch todo; the receiver decides the effect
// against the immutable intake history and signs a withdrawal receipt.
const WITHDRAWAL_DOMAIN = 'visit-exchange.withdrawal.v1';
const RECEIPT_DOMAIN = 'visit-exchange.withdrawal-receipt.v1';

export const WITHDRAWAL_FIELDS = [
  'version', 'directory', 'route', 'sender', 'receiver',
  'sequence', 'envelope', 'operation', 'reason', 'requestedAt',
];

export const WITHDRAWAL_RECEIPT_FIELDS = [
  'version', 'directory', 'route', 'sender', 'receiver', 'sequence', 'envelope',
  'withdrawal', 'receivedAt', 'decidedAt', 'status', 'targetOutcome',
  'adoptedRevision', 'adoptedChecksum',
];

// blocking:     the named envelope is not terminally decided yet; the verified
//               withdrawal is on record and the position will settle as withdrawn.
// withdrawn:    the named position reached its terminal outcome as 'withdrawn'.
// already-applied: the envelope had already been posted; the acceptance fact is
//               not rewritten and the receipt reports what the receiver adopted.
// already-decided: the envelope reached another non-posting terminal outcome.
// target-conflict: the claimed envelope digest does not match the position held.
export const WITHDRAWAL_STATUSES = [
  'blocking', 'withdrawn', 'already-applied', 'already-decided', 'target-conflict',
];

function signingBytes(domain, body) {
  return Buffer.from(serialize([domain, body]));
}

function withdrawalBody(context, route, raw) {
  shape(raw, WITHDRAWAL_FIELDS, 'withdrawal body');
  choose(raw.version, [1], 'withdrawal version');
  requireThat(raw.directory === context.trusted.checksum, 'directory-binding',
    'Withdrawal uses a different directory');
  requireThat(raw.sender === route.sender && raw.receiver === route.receiver,
    'withdrawal-endpoint', 'Withdrawal endpoints do not match the assigned route');
  int(raw.sequence, 'withdrawn sequence', 1);
  digestId(raw.envelope, 'withdrawn envelope');
  identifier(raw.operation, 'withdrawal operation');
  text(raw.reason, 'withdrawal reason', 160);
  boundedTime(raw.requestedAt, 'withdrawal requested at');
  return raw;
}

function receiptBody(context, route, raw) {
  shape(raw, WITHDRAWAL_RECEIPT_FIELDS, 'withdrawal receipt body');
  choose(raw.version, [1], 'withdrawal receipt version');
  requireThat(raw.directory === context.trusted.checksum, 'directory-binding',
    'Withdrawal receipt uses a different directory');
  requireThat(raw.sender === route.sender && raw.receiver === route.receiver,
    'withdrawal-receipt-endpoint', 'Withdrawal receipt endpoints do not match the route');
  int(raw.sequence, 'withdrawn sequence', 1);
  digestId(raw.envelope, 'target envelope');
  digestId(raw.withdrawal, 'withdrawal document');
  choose(raw.status, WITHDRAWAL_STATUSES, 'withdrawal status');
  if (raw.targetOutcome !== null) choose(raw.targetOutcome, OUTCOMES, 'target outcome');
  if (raw.adoptedRevision !== null) int(raw.adoptedRevision, 'adopted revision', 1);
  if (raw.adoptedChecksum !== null) digestId(raw.adoptedChecksum, 'adopted checksum');
  boundedTime(raw.receivedAt, 'withdrawal received at');
  boundedTime(raw.decidedAt, 'withdrawal decided at');
  requireThat(raw.decidedAt >= raw.receivedAt, 'withdrawal-time',
    'Withdrawal decision precedes its receipt');
  switch (raw.status) {
    case 'blocking':
      requireThat(raw.targetOutcome === null && raw.adoptedRevision === null &&
        raw.adoptedChecksum === null, 'withdrawal-receipt',
        'A blocking withdrawal receipt cannot report an adoption');
      break;
    case 'withdrawn':
      requireThat(raw.targetOutcome === 'withdrawn' && raw.adoptedRevision === null,
        'withdrawal-receipt', 'Withdrawn receipt disagrees with its target outcome');
      break;
    case 'already-applied':
      requireThat(raw.targetOutcome === 'applied' && Number.isSafeInteger(raw.adoptedRevision) &&
        raw.adoptedRevision >= 1 && typeof raw.adoptedChecksum === 'string' &&
        /^[0-9a-f]{64}$/u.test(raw.adoptedChecksum), 'withdrawal-receipt',
        'An already-applied receipt must report the adopted revision and checksum');
      break;
    case 'already-decided':
      requireThat(raw.targetOutcome !== null && raw.targetOutcome !== 'applied' &&
        raw.targetOutcome !== 'withdrawn', 'withdrawal-receipt',
        'Already-decided receipt must name the original terminal outcome');
      break;
    case 'target-conflict':
      break;
    default:
      break;
  }
  return raw;
}

export function makeWithdrawal(context, route, input) {
  const body = withdrawalBody(context, route, {
    version: 1, directory: context.trusted.checksum, route: route.name,
    sender: route.sender, receiver: route.receiver,
    sequence: input.sequence, envelope: input.envelope, operation: input.operation,
    reason: input.reason ?? 'sender-withdrawal', requestedAt: input.requestedAt,
  });
  const signature = sign(null, signingBytes(WITHDRAWAL_DOMAIN, body), context.local.key)
    .toString('base64url');
  const document = { body, signature };
  return { document, fingerprint: digest(document) };
}

export function authenticateWithdrawal(context, raw, side = 'receiver') {
  shape(raw, ['body', 'signature'], 'withdrawal');
  shape(raw.body, WITHDRAWAL_FIELDS, 'withdrawal body');
  const route = routeFor(context, raw.body.route, side);
  const body = withdrawalBody(context, route, raw.body);
  const signatureBytes = binary(raw.signature, 64, 'withdrawal signature');
  requireThat(verify(null, signingBytes(WITHDRAWAL_DOMAIN, body),
    context.trusted.peers.get(route.sender).key, signatureBytes),
  'invalid-withdrawal-signature', 'Withdrawal signature is not valid for the assigned sender');
  return { body, document: raw, route, fingerprint: digest(raw) };
}

export function makeWithdrawalReceipt(context, withdrawal, decision) {
  const target = withdrawal.body;
  const body = receiptBody(context, withdrawal.route, {
    version: 1, directory: target.directory, route: target.route,
    sender: target.sender, receiver: target.receiver, sequence: target.sequence,
    envelope: target.envelope, withdrawal: withdrawal.fingerprint,
    receivedAt: decision.receivedAt, decidedAt: decision.decidedAt,
    status: decision.status, targetOutcome: decision.targetOutcome ?? null,
    adoptedRevision: decision.adoptedRevision ?? null,
    adoptedChecksum: decision.adoptedChecksum ?? null,
  });
  const signature = sign(null, signingBytes(RECEIPT_DOMAIN, body), context.local.key)
    .toString('base64url');
  const document = { body, signature };
  return { document, fingerprint: digest(document) };
}

export function authenticateWithdrawalReceipt(context, raw, side = 'sender') {
  shape(raw, ['body', 'signature'], 'withdrawal receipt');
  shape(raw.body, WITHDRAWAL_RECEIPT_FIELDS, 'withdrawal receipt body');
  const route = routeFor(context, raw.body.route, side);
  const body = receiptBody(context, route, raw.body);
  const signatureBytes = binary(raw.signature, 64, 'withdrawal receipt signature');
  requireThat(verify(null, signingBytes(RECEIPT_DOMAIN, body),
    context.trusted.peers.get(route.receiver).key, signatureBytes),
  'invalid-withdrawal-receipt-signature',
  'Withdrawal receipt signature does not belong to the authorized receiver');
  return { body, document: raw, route, fingerprint: digest(raw) };
}

export function bindWithdrawalReceipt(receipt, withdrawal, now) {
  const { body, route } = receipt;
  const target = withdrawal.body;
  requireThat(body.withdrawal === withdrawal.fingerprint && body.route === target.route &&
    body.sequence === target.sequence && body.envelope === target.envelope,
  'withdrawal-receipt-binding', 'Withdrawal receipt does not match the recorded withdrawal');
  requireThat(body.receivedAt >= target.requestedAt - route.futureSkewMs &&
    body.decidedAt <= now + route.futureSkewMs,
  'withdrawal-receipt-time', 'Withdrawal receipt falls outside the accepted clock range');
  return receipt;
}
