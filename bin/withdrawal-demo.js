// Synthetic acceptance route for the two-end verifiable withdrawal procedure.
//
// Scenario A (route field-to-north): the withdrawal reaches the receiver BEFORE
// the wrong-revision original. The withdrawal is re-sent once and the original is
// re-sent once; the wrong position settles as 'withdrawn' without posting, the
// corrected revision and another legitimate matter continue, and sender todos
// are checked against the receiver's original records.
//
// Scenario B (route field-to-south): the wrong item was already registered and
// its signed receipt is still on the road. The later withdrawal is answered
// 'already-applied' with the adopted revision/checksum; the lost receipt is
// recovered from the receiver and the sender then files a correction revision.
//
// Scenario C (route field-to-east): the original only reaches the out-of-order
// buffer while its predecessor is missing; the withdrawal result is queryable
// there and blocks posting once the gap closes.
import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { directory, stationSecrets } from '../contract/directory.js';
import { digest } from '../contract/value.js';
import { createStation, station } from '../office/station.js';
import { bundle } from '../transport/bundle.js';
import { authenticateWithdrawal, authenticateWithdrawalReceipt } from '../transport/withdraw.js';

const SENDER = 'field-post';
const NORTH = 'north-intake';
const SOUTH = 'south-intake';
const EAST = 'east-intake';
const ROUTE_A = 'field-to-north';
const ROUTE_B = 'field-to-south';
const ROUTE_C = 'field-to-east';

const keyPair = () => generateKeyPairSync('ed25519');

function buildEnvironment(root) {
  const names = [SENDER, NORTH, SOUTH, EAST];
  const actors = Object.fromEntries(names.map(name => [name, keyPair()]));
  const routeDefs = [
    [ROUTE_A, NORTH, 2],
    [ROUTE_B, SOUTH, 2],
    [ROUTE_C, EAST, 2],
  ];
  const routes = routeDefs.map(([name, receiver, maxGap]) => ({
    name, sender: SENDER, receiver,
    kinds: ['visit-note', 'service-request'], classes: ['field'],
    lifetimeMs: 120_000, futureSkewMs: 1000, maxGap, maxOpen: 8,
  }));
  const document = {
    version: 1, network: 'withdrawal-demo-county',
    stations: names.map(name => ({
      name, publicKey: actors[name].publicKey.export({ format: 'der', type: 'spki' }).toString('base64url'),
    })),
    routes,
  };
  const keys = routes.map(({ name }) => ({ route: name, key: randomBytes(32).toString('base64url') }));
  let time = 1_800_000_000_000;
  const clock = () => time;
  const credentials = Object.fromEntries(names.map(name => [name, {
    station: name,
    privateKey: actors[name].privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64url'),
    routeKeys: keys.filter(entry => routes.some(route => route.name === entry.route &&
      [route.sender, route.receiver].includes(name))),
  }]));
  const paths = Object.fromEntries(names.map(name => [name, join(root, `${name}.db`)]));
  for (const name of names) createStation(paths[name], document, credentials[name], clock);
  const apis = Object.fromEntries(names.map(name =>
    [name, station(paths[name], document, credentials[name], clock)]));
  const contexts = Object.fromEntries(names.map(name => [name, {
    trusted: directory(document), local: stationSecrets(credentials[name], directory(document)),
  }]));
  return {
    document, clock,
    advance: delta => { time += delta; },
    api: name => apis[name],
    context: name => contexts[name],
    pack: (kind, items) => bundle(document.network, kind, items),
    entry(reference, revision, summary, extra = {}) {
      return {
        reference, revision, kind: 'service-request', classification: 'field',
        round: revision === 1 ? 'initial' : revision === 2 ? 'follow-up' : 'review',
        observedAt: time, summary, ...extra,
      };
    },
    close: () => Object.values(apis).forEach(api => api.close()),
  };
}

function consistencyTable(sender, receiver, route, sequences) {
  const positions = {};
  for (const sequence of sequences) {
    const fromSender = sender.position(route, sequence);
    const fromReceiver = receiver.position(route, sequence);
    assert.ok(fromSender && fromReceiver, `missing position ${route}#${sequence}`);
    assert.equal(fromSender.digest, fromReceiver.digest, `digest mismatch ${route}#${sequence}`);
    const senderOutcome = fromSender.confirmed?.outcome ?? null;
    const receiverOutcome = fromReceiver.outcome === 'waiting-for-predecessor'
      ? 'waiting-for-predecessor' : fromReceiver.outcome;
    assert.equal(senderOutcome, receiverOutcome, `outcome mismatch ${route}#${sequence}`);
    positions[sequence] = {
      digest: fromReceiver.digest,
      senderOutcome, receiverOutcome,
    };
  }
  assert.equal(sender.route(route).sentThrough, receiver.route(route).processedThrough);
  return {
    route,
    sentThrough: sender.route(route).sentThrough,
    processedThrough: receiver.route(route).processedThrough,
    positions,
    consistent: true,
  };
}

function exerciseWithdrawBeforeArrival(env) {
  const sender = env.api(SENDER);
  const north = env.api(NORTH);
  const { entry, pack, advance, context } = env;

  const wrongEntry = entry('gate-order', 1, 'WRONG revision sealed for the temporary gate instruction');
  const wrong = sender.issue({ route: ROUTE_A, operation: 'wrong-revision-seal', entry: wrongEntry });

  const filed = sender.withdraw({
    route: ROUTE_A, operation: 'recall-wrong-revision', sequence: 1, reason: 'wrong-revision',
  });
  assert.equal(filed.duplicate, false);
  const withdrawalBundle = sender.withdrawals(ROUTE_A);
  const verifiedAtNorth = authenticateWithdrawal(context(NORTH), withdrawalBundle.items[0]);
  assert.equal(verifiedAtNorth.route.name, ROUTE_A);

  // 1) Withdrawal arrives first and is signed back as 'blocking'.
  const firstImport = north.receiveWithdrawals(withdrawalBundle);
  const withdrawalReceipt = firstImport.withdrawalReceipts.items[0];
  assert.equal(withdrawalReceipt.body.status, 'blocking');
  authenticateWithdrawalReceipt(context(SENDER), withdrawalReceipt);

  // 2) The withdrawal is re-sent once; the receiver returns the same receipt.
  const resendImport = north.receiveWithdrawals(withdrawalBundle);
  assert.deepEqual(resendImport.withdrawalReceipts.items[0], withdrawalReceipt);
  assert.equal(resendImport.withdrawals[0].duplicate, true);

  advance(100);
  // 3) The corrected revision and one unrelated legitimate matter are dispatched.
  const corrected = sender.issue({
    route: ROUTE_A, operation: 'corrected-revision-seal',
    entry: entry('gate-order', 1, 'CORRECT revised temporary gate instruction'),
  });
  const other = sender.issue({
    route: ROUTE_A, operation: 'routine-matters',
    entry: entry('road-patrol', 1, 'Legitimate patrol arrangement that must continue'),
  });
  const envelopes = sender.outgoing(ROUTE_A).items;
  const [wrongPacket, correctedPacket, otherPacket] = envelopes;
  assert.equal(wrongPacket.header.sequence, wrong.sequence);
  assert.equal(correctedPacket.header.sequence, corrected.sequence);
  assert.equal(otherPacket.header.sequence, other.sequence);

  // 4) The original wrong seal arrives and is blocked into terminal 'withdrawn'.
  const wrongDelivery = north.receive(pack('envelopes', [wrongPacket]));
  const withdrawnProof = wrongDelivery.confirmations.items[0];
  assert.equal(withdrawnProof.body.outcome, 'withdrawn');
  assert.equal(withdrawnProof.body.envelope, wrong.digest);

  // 5) The original is re-sent once; the signed terminal receipt is restored.
  const originalReplay = north.receive(pack('envelopes', [wrongPacket]));
  assert.deepEqual(originalReplay.confirmations.items[0], withdrawnProof);

  // 6) The corrected item and the unrelated matter settle and post.
  const nextDelivery = north.receive(pack('envelopes', [correctedPacket, otherPacket]));
  assert.deepEqual(nextDelivery.confirmations.items.map(p => p.body.outcome), ['applied', 'applied']);
  assert.equal(north.notice(ROUTE_A, 'gate-order').entry.summary,
    'CORRECT revised temporary gate instruction');
  assert.equal(north.notice(ROUTE_A, 'gate-order').evidence.sequence, 2);
  assert.equal(north.notice(ROUTE_A, 'road-patrol').evidence.sequence, 3);

  // 7) Bring all receipts home and register the withdrawal receipt.
  sender.confirm(pack('confirmations', [withdrawnProof, ...nextDelivery.confirmations.items]));
  const withdrawalAck = sender.confirmWithdrawals(firstImport.withdrawalReceipts);
  assert.equal(withdrawalAck.receipts[0].status, 'blocking');

  // 8) Current todos vs the receiver's original records.
  const queue = sender.queue(ROUTE_A);
  assert.equal(queue.positions.every(p => p.status === 'confirmed'), true);
  assert.equal(sender.outgoing(ROUTE_A).items.length, 0);
  const consistency = consistencyTable(sender, north, ROUTE_A, [1, 2, 3]);
  const senderVerify = sender.verify();
  const northVerify = north.verify();
  assert.deepEqual(north.verify(northVerify.audit.head), northVerify);
  assert.deepEqual(sender.verify(senderVerify.audit.head), senderVerify);

  return {
    case: 'withdrawal-before-arrival',
    route: ROUTE_A,
    withdrawal: {
      digest: filed.digest,
      receiptStatus: withdrawalReceipt.body.status,
      withdrawalResendIdentical: true,
      receiptSignatureVerifiedBySender: true,
    },
    original: {
      sequence: 1, outcome: withdrawnProof.body.outcome,
      originalResendRestoredSameReceipt: true,
    },
    followingPositions: {
      2: north.position(ROUTE_A, 2).outcome,
      3: north.position(ROUTE_A, 3).outcome,
    },
    landed: {
      gateOrderRevision: north.notice(ROUTE_A, 'gate-order').entry.revision,
      gateOrderSummary: north.notice(ROUTE_A, 'gate-order').entry.summary,
      roadPatrolSequence: north.notice(ROUTE_A, 'road-patrol').evidence.sequence,
    },
    todoRemaining: sender.outgoing(ROUTE_A).items.length,
    queueWithdrawalAnnotation: queue.positions[0].withdrawal,
    consistency,
    verify: { senderAuditEvents: senderVerify.audit.events, receiverAuditEvents: northVerify.audit.events },
  };
}

function exerciseRegisteredReceiptInTransit(env) {
  const sender = env.api(SENDER);
  const south = env.api(SOUTH);
  const { entry, pack, advance, context } = env;

  const wrongEntry = entry('gate-order', 1, 'WRONG revision that was already registered');
  sender.issue({ route: ROUTE_B, operation: 'wrong-registered-seal', entry: wrongEntry });
  const delivered = south.receive(sender.outgoing(ROUTE_B));
  const appliedProof = delivered.confirmations.items[0];
  assert.equal(appliedProof.body.outcome, 'applied');

  // The receipt is deliberately not carried back: the sender still has an open
  // todo and cannot distinguish this from an item still in transit.
  assert.equal(sender.position(ROUTE_B, 1).confirmed, null);
  assert.equal(sender.outgoing(ROUTE_B).items.length, 1);
  assert.equal(sender.queue(ROUTE_B).positions[0].status, 'awaiting-confirmation');

  const filed = sender.withdraw({
    route: ROUTE_B, operation: 'recall-after-registration', sequence: 1, reason: 'wrong-revision',
  });
  const withdrawalBundle = sender.withdrawals(ROUTE_B);
  const imported = south.receiveWithdrawals(withdrawalBundle);
  const receiptBody = imported.withdrawalReceipts.items[0].body;
  assert.equal(receiptBody.status, 'already-applied');
  assert.equal(receiptBody.targetOutcome, 'applied');
  assert.equal(receiptBody.adoptedRevision, 1);
  assert.equal(receiptBody.adoptedChecksum, digest(wrongEntry));
  authenticateWithdrawalReceipt(context(SENDER), imported.withdrawalReceipts.items[0]);

  // Withdrawal re-send is idempotent even in the late case.
  const resend = south.receiveWithdrawals(withdrawalBundle);
  assert.deepEqual(resend.withdrawalReceipts.items[0], imported.withdrawalReceipts.items[0]);

  // The signed envelope receipt was lost on the road; recover it from the
  // receiver's confirmation pages instead of re-processing the item.
  const recovered = south.confirmations(ROUTE_B, 0, 32);
  assert.deepEqual(recovered.confirmations.items[0], appliedProof);
  assert.equal(sender.confirm(recovered.confirmations).confirmed[0].through, 1);
  const withdrawalAck = sender.confirmWithdrawals(imported.withdrawalReceipts);
  assert.equal(withdrawalAck.receipts[0].status, 'already-applied');

  // The historical acceptance stays untouched and queryable.
  assert.equal(south.notice(ROUTE_B, 'gate-order').entry.summary, wrongEntry.summary);
  const senderView = sender.withdrawal(ROUTE_B, 1);
  assert.equal(senderView.receipt.status, 'already-applied');
  assert.equal(senderView.receipt.adoptedChecksum, digest(wrongEntry));
  assert.equal(senderView.target.confirmedOutcome, 'applied');

  // Based on what the receiver actually adopted, the sender submits a correction.
  advance(100);
  sender.issue({
    route: ROUTE_B, operation: 'correction-revision-2',
    entry: entry('gate-order', 2, 'CORRECT correction revision 2', { round: 'follow-up' }),
  });
  const correctionDelivery = south.receive(sender.outgoing(ROUTE_B));
  assert.deepEqual(correctionDelivery.confirmations.items.map(p => p.body.outcome), ['applied']);

  // Another legal matter continues on the same route.
  sender.issue({
    route: ROUTE_B, operation: 'routine-permit',
    entry: entry('site-permit', 1, 'Routine site permit that proceeds normally'),
  });
  const routineDelivery = south.receive(sender.outgoing(ROUTE_B));
  assert.equal(routineDelivery.confirmations.items[0].body.outcome, 'applied');
  sender.confirm(pack('confirmations', [
    ...correctionDelivery.confirmations.items, ...routineDelivery.confirmations.items,
  ]));

  const latest = south.notice(ROUTE_B, 'gate-order');
  const historical = south.notice(ROUTE_B, 'gate-order', 1);
  assert.equal(latest.entry.revision, 2);
  assert.equal(latest.entry.summary, 'CORRECT correction revision 2');
  assert.equal(historical.entry.summary, wrongEntry.summary);
  assert.equal(historical.evidence.sequence, 1);

  const consistency = consistencyTable(sender, south, ROUTE_B, [1, 2, 3]);
  const senderVerify = sender.verify();
  const southVerify = south.verify();
  assert.deepEqual(south.verify(southVerify.audit.head), southVerify);
  assert.deepEqual(sender.verify(senderVerify.audit.head), senderVerify);

  return {
    case: 'registered-but-receipt-in-transit',
    route: ROUTE_B,
    original: {
      sequence: 1, receiverOutcome: 'applied',
      adoptedRevision: receiptBody.adoptedRevision,
      adoptedChecksumMatchesSealedEntry: receiptBody.adoptedChecksum === digest(wrongEntry),
      receiptRecoveredFromReceiverPages: true,
    },
    withdrawal: {
      digest: filed.digest,
      receiptStatus: receiptBody.status,
      withdrawalResendIdentical: true,
      acceptanceFactRewritten: false,
    },
    correction: {
      revision: latest.entry.revision,
      summary: latest.entry.summary,
      historicalRevisionOnePreserved: historical.entry.summary === wrongEntry.summary,
    },
    continuingMatter: { reference: 'site-permit', sequence: 3, outcome: 'applied' },
    todoRemaining: sender.outgoing(ROUTE_B).items.length,
    consistency,
    verify: { senderAuditEvents: senderVerify.audit.events, receiverAuditEvents: southVerify.audit.events },
  };
}

function exerciseBufferedPosition(env) {
  const sender = env.api(SENDER);
  const east = env.api(EAST);
  const { entry, pack } = env;

  sender.issue({ route: ROUTE_C, operation: 'east-predecessor', entry: entry('east-predecessor', 1, 'Legitimate missing predecessor') });
  sender.issue({ route: ROUTE_C, operation: 'east-buffered-wrong', entry: entry('east-gap-item', 1, 'Wrong item parked in the gap') });
  const [predecessorPacket, targetPacket] = sender.outgoing(ROUTE_C).items;

  const parked = east.receive(pack('envelopes', [targetPacket]));
  assert.deepEqual(parked.buffered, [{ route: ROUTE_C, sequence: 2 }]);
  assert.equal(east.position(ROUTE_C, 2).outcome, 'waiting-for-predecessor');

  sender.withdraw({ route: ROUTE_C, operation: 'recall-buffered', sequence: 2, reason: 'wrong-revision' });
  const imported = east.receiveWithdrawals(sender.withdrawals(ROUTE_C));
  assert.equal(imported.withdrawalReceipts.items[0].body.status, 'blocking');

  // The withdrawal result is queryable while the original sits in the disorder area.
  const viewWhileBuffered = east.withdrawal(ROUTE_C, 2);
  assert.equal(viewWhileBuffered.receipt.status, 'blocking');
  assert.equal(viewWhileBuffered.target.outcome, 'waiting-for-predecessor');
  assert.equal(viewWhileBuffered.target.heldDigest, digest(targetPacket));

  east.receiveWithdrawals(sender.withdrawals(ROUTE_C));

  // Closing the predecessor gap releases the buffer: predecessor applies, the
  // withdrawn target closes without posting.
  const released = east.receive(pack('envelopes', [predecessorPacket]));
  assert.deepEqual(released.confirmations.items.map(p => [p.body.sequence, p.body.outcome]),
    [[1, 'applied'], [2, 'withdrawn']]);
  assert.equal(east.notice(ROUTE_C, 'east-predecessor').evidence.sequence, 1);
  assert.equal(east.notice(ROUTE_C, 'east-gap-item'), null);
  assert.equal(east.withdrawal(ROUTE_C, 2).target.outcome, 'withdrawn');

  const proofs = released.confirmations.items;
  sender.confirm(pack('confirmations', proofs));
  sender.confirmWithdrawals(imported.withdrawalReceipts);
  const consistency = consistencyTable(sender, east, ROUTE_C, [1, 2]);
  const eastVerify = east.verify();
  assert.deepEqual(east.verify(eastVerify.audit.head), eastVerify);

  return {
    case: 'withdrawal-queryable-in-out-of-order-area',
    route: ROUTE_C,
    bufferedSequence: 2,
    withdrawalStatusWhileBuffered: 'blocking',
    targetOutcomeAfterGapCloses: east.position(ROUTE_C, 2).outcome,
    predecessorOutcome: east.position(ROUTE_C, 1).outcome,
    bufferedWrongNoticeLanded: false,
    consistency,
    receiverAuditEvents: eastVerify.audit.events,
  };
}

const root = mkdtempSync(join(tmpdir(), 'visit-withdrawal-demo-'));
const env = buildEnvironment(root);
try {
  const results = [
    exerciseWithdrawBeforeArrival(env),
    exerciseRegisteredReceiptInTransit(env),
    exerciseBufferedPosition(env),
  ];
  env.close();
  process.stdout.write(`${JSON.stringify({ ok: true, network: env.document.network, results }, null, 2)}\n`);
} catch (error) {
  env.close();
  process.stderr.write(`${JSON.stringify({ ok: false, code: error.code ?? 'demo-failed', error: error.message })}\n`);
  process.exitCode = 1;
} finally {
  rmSync(root, { recursive: true, force: true });
}
