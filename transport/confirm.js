import { sign, verify } from 'node:crypto';
import { routeFor } from '../contract/directory.js';
import { binary, boundedTime, choose, digest, digestId, int, requireThat, serialize, shape } from '../contract/value.js';

const DOMAIN = 'visit-exchange.confirmation.v1';
const FIELDS = ['version', 'directory', 'route', 'sender', 'receiver', 'sequence', 'envelope', 'receivedAt', 'decidedAt', 'outcome'];

export const OUTCOMES = [
  'applied', 'already-applied', 'expired', 'unreadable', 'route-scope', 'observation-time',
  'older-revision', 'revision-conflict', 'revision-gap', 'identity-change', 'observation-regressed',
  'withdrawn',
];

function signedBytes(body) {
  return Buffer.from(serialize([DOMAIN, body]));
}

function confirmationBody(context, route, raw) {
  shape(raw, FIELDS, 'confirmation body');
  choose(raw.version, [1], 'confirmation version');
  requireThat(raw.directory === context.trusted.checksum, 'directory-binding', 'Confirmation uses a different directory');
  requireThat(raw.sender === route.sender && raw.receiver === route.receiver,
    'confirmation-endpoint', 'Confirmation endpoints do not match the route');
  int(raw.sequence, 'confirmation sequence', 1);
  digestId(raw.envelope, 'confirmed envelope');
  choose(raw.outcome, OUTCOMES, 'confirmation outcome');
  boundedTime(raw.receivedAt, 'received at');
  boundedTime(raw.decidedAt, 'decided at');
  requireThat(raw.decidedAt >= raw.receivedAt, 'confirmation-time', 'Confirmation precedes receipt');
  return raw;
}

export function makeConfirmation(context, item, receivedAt, decidedAt, outcome) {
  const { header, route, fingerprint } = item;
  const body = confirmationBody(context, route, {
    version: 1, directory: header.directory, route: route.name, sender: route.sender, receiver: route.receiver,
    sequence: header.sequence, envelope: fingerprint, receivedAt, decidedAt, outcome,
  });
  const signature = sign(null, signedBytes(body), context.local.key).toString('base64url');
  const document = { body, signature };
  return { document, fingerprint: digest(document) };
}

export function authenticateConfirmation(context, raw, side = 'sender') {
  shape(raw, ['body', 'signature'], 'confirmation');
  shape(raw.body, FIELDS, 'confirmation body');
  const route = routeFor(context, raw.body.route, side);
  const body = confirmationBody(context, route, raw.body);
  const checked = binary(raw.signature, 64, 'confirmation signature');
  requireThat(verify(null, signedBytes(body), context.trusted.peers.get(route.receiver).key, checked),
    'invalid-confirmation', 'Confirmation signature does not belong to the authorized receiver');
  return { body, document: raw, route, fingerprint: digest(raw) };
}

export function bindConfirmation(item, header, digest, now) {
  const { body, route } = item;
  requireThat(body.envelope === digest && body.sequence === header.sequence && body.route === header.route,
    'confirmation-binding', 'Confirmation does not match the queued envelope');
  requireThat(body.receivedAt >= header.issuedAt - route.futureSkewMs && body.decidedAt <= now + route.futureSkewMs,
    'confirmation-time', 'Confirmation falls outside the accepted clock range');
  requireThat((body.outcome === 'expired') === (body.decidedAt >= header.expiresAt),
    'confirmation-expiry', 'Confirmation outcome disagrees with the envelope expiry');
}
