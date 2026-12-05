import assert from 'node:assert/strict';
import test from 'node:test';
import { randomBytes } from 'node:crypto';
import { directory, stationSecrets } from '../contract/directory.js';
import { digest, GENESIS, serialize } from '../contract/value.js';
import { authenticateConfirmation, makeConfirmation } from '../transport/confirm.js';
import { authenticateEnvelope, makeEnvelope, unsealNotice } from '../transport/seal.js';
import { entry, issue, NOW, ROUTE, SECOND, scenario } from './scenario.js';

test('directory digest is stable with reordered route, station and category lists', t => {
  const { document } = scenario(t);
  const reordered = structuredClone(document);
  reordered.routes.reverse();
  reordered.stations.reverse();
  for (const route of reordered.routes) route.kinds.reverse();
  assert.deepEqual(directory(reordered).document, directory(document).document);
  assert.equal(directory(reordered).checksum, directory(document).checksum);
  reordered.routes[0].maxOpen += 1;
  assert.notEqual(directory(reordered).checksum, directory(document).checksum);
});

test('directory rejects ambiguous peer identities and unused or reused route keys', t => {
  const { document, credentials } = scenario(t);
  const ambiguous = structuredClone(document);
  ambiguous.stations[1].publicKey = ambiguous.stations[0].publicKey;
  assert.throws(() => directory(ambiguous), { code: 'duplicate-entry' });
  const peers = directory(document);
  const wrongStation = structuredClone(credentials.office);
  wrongStation.privateKey = credentials.review.privateKey;
  assert.throws(() => stationSecrets(wrongStation, peers), { code: 'station-key' });
  const copiedRoute = structuredClone(credentials.office);
  copiedRoute.routeKeys.push(...credentials.review.routeKeys);
  assert.throws(() => stationSecrets(copiedRoute, peers), { code: 'route-secrets' });
  const reused = structuredClone(credentials.village);
  reused.routeKeys[1].key = reused.routeKeys[0].key;
  assert.throws(() => stationSecrets(reused, peers), { code: 'duplicate-entry' });
});

test('invalid directory endpoints and invalid protocol limits do not establish routes', t => {
  const { document } = scenario(t);
  const same = structuredClone(document);
  same.routes[0].receiver = same.routes[0].sender;
  assert.throws(() => directory(same), { code: 'invalid-route' });
  const uncontrolled = structuredClone(document);
  uncontrolled.routes[1].maxGap = 250;
  assert.throws(() => directory(uncontrolled), { code: 'invalid-number' });
  const unexpectedClass = structuredClone(document);
  unexpectedClass.routes[0].classes = ['personal-data'];
  assert.throws(() => directory(unexpectedClass), { code: 'invalid-choice' });
});

test('sealed content opens only with matching authenticated route and context', t => {
  const data = scenario(t);
  const origin = data.context('village');
  const office = data.context('office');
  const initial = entry('sealed-reference');
  const route = origin.trusted.routes.get(ROUTE);
  const header = { sequence: 1, previous: GENESIS, issuedAt: NOW, expiresAt: NOW + 10_000 };
  const first = makeEnvelope(origin, route, initial, header);
  const second = makeEnvelope(origin, route, initial, header);
  assert.notEqual(first.packet.nonce, second.packet.nonce);
  assert.notEqual(first.packet.encrypted, second.packet.encrypted);
  assert.notEqual(first.fingerprint, second.fingerprint);
  assert.ok(!serialize(first.packet).includes(initial.reference));
  assert.ok(!serialize(first.packet).includes(initial.summary));
  const matched = authenticateEnvelope(office, first.packet);
  assert.equal(matched.fingerprint, first.fingerprint);
  assert.deepEqual(unsealNotice(office, matched), initial);
  assert.throws(() => authenticateEnvelope(data.context('review'), first.packet), { code: 'route-endpoint' });
  office.local.routeKeys.set(ROUTE, randomBytes(32));
  assert.throws(() => unsealNotice(office, matched), { code: 'cannot-open' });
});

test('signed packet integrity covers position, wire ciphertext and pinned directory', t => {
  const data = scenario(t);
  issue(data.sender, 'put');
  const packet = data.sender.outgoing(ROUTE).items[0];
  const withSequence = { ...packet, header: { ...packet.header, sequence: 2 } };
  const withTag = { ...packet, tag: randomBytes(16).toString('base64url') };
  const withOtherDirectory = { ...packet, header: { ...packet.header, directory: '1'.repeat(64) } };
  const withEncoding = { ...packet, signature: `${packet.signature}=` };
  for (const altered of [withSequence, withTag]) {
    assert.throws(() => data.receiver.receive(data.pack('envelopes', [altered])), { code: 'invalid-signature' });
  }
  assert.throws(() => data.receiver.receive(data.pack('envelopes', [withOtherDirectory])), { code: 'directory-binding' });
  assert.throws(() => data.receiver.receive(data.pack('envelopes', [withEncoding])), { code: 'invalid-encoding' });
  assert.equal(data.receiver.route(ROUTE).processedThrough, 0);
  assert.equal(data.receiver.audit().events.length, 0);
  assert.equal(data.receiver.receive(data.pack('envelopes', [packet])).confirmations.items[0].body.outcome, 'applied');
});

test('outgoing policy verifies kind, classification, observed time and document shape', t => {
  const { sender } = scenario(t);
  const cases = [
    ['private', entry('secret', { classification: 'restricted' }), 'route-scope'],
    ['unknown', entry('wrong-kind', { kind: 'follow-up' }), 'route-scope'],
    ['future', entry('early-doc', { observedAt: NOW + 1 }), 'observation-time'],
    ['excess', entry('extra-field', { payload: 'sample' }), 'invalid-fields'],
    ['multibyte', entry('long-text', { summary: '光'.repeat(801) }), 'invalid-text'],
  ];
  for (const [operation, record, code] of cases) {
    assert.throws(() => issue(sender, operation, record), { code });
  }
  assert.throws(() => issue(sender, 'out-of-range', entry(), { lifetime: 90_001 }), { code: 'invalid-number' });
  assert.equal(sender.route(ROUTE).sentThrough, 0);
  assert.equal(sender.audit().events.length, 0);
  assert.equal(issue(sender, 'valid-notice').sequence, 1);
});

test('receiver confirmation binds receiver signature and exact envelope digest', t => {
  const data = scenario(t);
  issue(data.sender, 'known');
  const outgoing = data.sender.outgoing(ROUTE);
  const result = data.receiver.receive(outgoing);
  const proof = result.confirmations.items[0];
  const checked = authenticateConfirmation(data.context('village'), proof);
  assert.equal(checked.body.envelope, digest(outgoing.items[0]));
  assert.equal(checked.body.outcome, 'applied');
  const edited = { ...proof, body: { ...proof.body, outcome: 'already-applied' } };
  assert.throws(() => data.sender.confirm(data.pack('confirmations', [edited])), { code: 'invalid-confirmation' });
  assert.equal(data.sender.position(ROUTE, 1).confirmed, null);
  const alternative = authenticateEnvelope(data.context('office'), outgoing.items[0]);
  alternative.fingerprint = 'f'.repeat(64);
  const unrelated = makeConfirmation(data.context('office'), alternative, NOW, NOW, 'applied').document;
  assert.throws(() => data.sender.confirm(data.pack('confirmations', [unrelated])), { code: 'confirmation-binding' });
  assert.equal(data.sender.confirm(result.confirmations).confirmed[0].through, 1);
});

test('different independent links keep their own sequence one and signing endpoints', t => {
  const { sender, receiver, other } = scenario(t);
  issue(sender, 'same-operation');
  issue(sender, 'same-operation', entry('different-desk'), { route: SECOND });
  const south = sender.outgoing(ROUTE);
  const north = sender.outgoing(SECOND);
  assert.equal(south.items[0].header.sequence, north.items[0].header.sequence);
  assert.notEqual(digest(south.items[0]), digest(north.items[0]));
  const proofA = receiver.receive(south).confirmations.items[0];
  const proofB = other.receive(north).confirmations.items[0];
  assert.notEqual(proofA.signature, proofB.signature);
  assert.equal(proofA.body.route, ROUTE);
  assert.equal(proofB.body.route, SECOND);
  assert.throws(() => receiver.receive(north), { code: 'route-endpoint' });
  assert.equal(receiver.notice(ROUTE, 'different-desk'), null);
});
