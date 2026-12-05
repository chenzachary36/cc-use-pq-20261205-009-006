import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createStation, station } from '../office/station.js';
import { bundle } from '../transport/bundle.js';

const names = ['meadow', 'service-desk', 'review-desk'];
const main = 'meadow-to-service';
const secondary = 'meadow-to-review';
const keyPair = () => generateKeyPairSync('ed25519');

function syntheticStations(root) {
  const actors = names.map(name => ({ name, ...keyPair() }));
  const routes = [[main, 'service-desk'], [secondary, 'review-desk']].map(([name, receiver]) => ({
    name, sender: 'meadow', receiver, kinds: ['service-request'], classes: ['field'],
    lifetimeMs: 90_000, futureSkewMs: 1000, maxGap: 2, maxOpen: 3,
  }));
  const directory = {
    version: 1, network: 'sample-county',
    stations: actors.map(({ name, publicKey }) => ({ name, publicKey: publicKey.export({ format: 'der', type: 'spki' }).toString('base64url') })),
    routes,
  };
  const keys = routes.map(({ name }) => ({ route: name, key: randomBytes(32).toString('base64url') }));
  let time = 1_800_000_000_000;
  const clock = () => time;
  const credentials = new Map(actors.map(({ name, privateKey }) => [name, {
    station: name, privateKey: privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64url'),
    routeKeys: keys.filter(entry => routes.some(route => route.name === entry.route &&
      [route.sender, route.receiver].includes(name))),
  }]));
  function path(name) {
    return join(root, `${name}.db`);
  }
  for (const name of names) createStation(path(name), directory, credentials.get(name), clock);
  return {
    open: name => station(path(name), directory, credentials.get(name), clock),
    advance: delta => { time += delta; },
    entry(reference, revision, summary) {
      return { reference, revision, kind: 'service-request', classification: 'field',
        round: revision === 1 ? 'initial' : 'follow-up', summary, observedAt: time };
    },
    pack: (kind, items) => bundle(directory.network, kind, items),
  };
}

function exercise(environment) {
  const { open, entry, pack, advance } = environment;
  const sender = open('meadow');
  let receiver = open('service-desk');
  const other = open('review-desk');
  const request = { route: main, operation: 'first-transfer', entry: entry('lane-lights', 1, 'Synthetic lighting incident') };
  try {
    sender.issue(request);
    advance(100);
    sender.issue({ route: main, operation: 'progress', entry: entry('lane-lights', 2, 'Synthetic contractor visit') });
    sender.issue({ route: main, operation: 'short-lived', lifetime: 50, entry: entry('other-lane', 1, 'Synthetic closed request') });
    sender.issue({ route: secondary, operation: 'review-copy', entry: entry('demo-review', 1, 'Synthetic review request') });
    const firstBatch = sender.outgoing(main);
    const [first, second, third] = firstBatch.items;
    assert.ok(!JSON.stringify(firstBatch).includes(request.entry.summary));
    const wrongTarget = () => other.receive(firstBatch);
    assert.throws(wrongTarget, { code: 'route-endpoint' });
    assert.equal(other.route(secondary).processedThrough, 0);
    assert.equal(other.receive(sender.outgoing(secondary)).confirmations.items[0].body.outcome, 'applied');

    const parked = receiver.receive(pack('envelopes', [second, third]));
    assert.deepEqual(parked.buffered.map(item => item.sequence), [2, 3]);
    assert.equal(receiver.notice(main, 'lane-lights'), null);
    assert.equal(parked.confirmations.items.length, 0);
    receiver.close();
    receiver = open('service-desk');
    advance(75);
    const resolved = receiver.receive(pack('envelopes', [first]));
    const proofs = resolved.confirmations.items;
    assert.deepEqual(proofs.map(item => item.body.outcome), ['applied', 'applied', 'expired']);
    assert.equal(receiver.notice(main, 'lane-lights').entry.revision, 2);
    assert.equal(receiver.notice(main, 'lane-lights', 1).entry.summary, request.entry.summary);
    assert.equal(receiver.notice(main, 'other-lane'), null);

    // The confirmation for the second transfer makes it back before the first.
    const late = sender.confirm(pack('confirmations', proofs.slice(1)));
    assert.deepEqual(late.confirmed, [{ route: main, through: 0 }]);
    assert.equal(sender.outgoing(main).items.length, 1);
    assert.throws(() => sender.issue({ ...request, operation: 'would-exceed-window' }), { code: 'send-window' });
    const replay = receiver.receive(sender.outgoing(main));
    assert.deepEqual(replay.confirmations.items, [proofs[0]]);
    assert.equal(sender.confirm(replay.confirmations).confirmed[0].through, 3);
    assert.equal(sender.outgoing(main).items.length, 0);
    assert.equal(sender.issue(request).duplicate, true);
    assert.equal(sender.route(main).sendCapacity, 3);
    const origin = sender.verify();
    const target = receiver.verify();
    assert.deepEqual(receiver.verify(target.audit.head), target);
    return {
      sent: sender.route(main).sentThrough,
      confirmed: sender.route(main).confirmedThrough,
      appliedRevision: receiver.notice(main, 'lane-lights').entry.revision,
      discardedExpired: receiver.position(main, 3).outcome,
      independentlyDelivered: other.route(secondary).processedThrough,
      audits: [origin.audit.events, target.audit.events],
    };
  } finally {
    sender.close();
    receiver.close();
    other.close();
  }
}

const root = mkdtempSync(join(tmpdir(), 'visit-exchange-'));
try {
  const result = exercise(syntheticStations(root));
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
} finally {
  rmSync(root, { recursive: true, force: true });
}
