import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { digest, serialize } from '../contract/value.js';
import { authenticateWithdrawal, makeWithdrawal } from '../transport/withdraw.js';
import { entry, issue, NOW, ROUTE, SECOND, scenario } from './scenario.js';

const CLI = fileURLToPath(new URL('../bin/visit-exchange.js', import.meta.url));

function tool(args) {
  const result = spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf-8', timeout: 10000 });
  if (result.error) throw result.error;
  const json = result.status === 0 ? JSON.parse(result.stdout) : null;
  const diagnostics = result.stderr.split('\n').filter(line => line.startsWith('{'));
  if (result.status !== 0) assert.equal(diagnostics.length, 1, result.stderr);
  return { status: result.status, json, error: result.status === 0 ? null : JSON.parse(diagnostics[0]) };
}

function withdrawalRequest(sequence, operation = 'recall-wrong', reason = 'wrong-revision') {
  return { route: ROUTE, operation, sequence, reason };
}

test('withdrawal before arrival blocks posting, survives resends, and lets corrected and later items continue', t => {
  const data = scenario(t, { maxOpen: 8, lifetimeMs: 120_000 });
  const { sender, receiver, other, pack } = data;

  const wrong = entry('gate-order', { revision: 1, summary: 'WRONG sealed revision draft' });
  const first = issue(sender, 'wrong-seal', wrong);

  // The sender cannot tell whether the original is in transit or registered; it
  // files the withdrawal against the explicit sealed position.
  const filed = sender.withdraw(withdrawalRequest(1));
  assert.equal(filed.duplicate, false);
  assert.equal(filed.sequence, 1);
  assert.equal(filed.envelope, first.digest);
  assert.ok(/^[0-9a-f]{64}$/u.test(filed.digest));
  const retried = sender.withdraw(withdrawalRequest(1));
  assert.deepEqual(retried, { ...filed, duplicate: true });
  assert.throws(() => sender.withdraw(withdrawalRequest(1, 'second-recall')), { code: 'withdrawal-exists' });

  const withdrawalBundle = sender.withdrawals(ROUTE);
  assert.equal(withdrawalBundle.kind, 'withdrawals');
  assert.equal(withdrawalBundle.items.length, 1);
  assert.equal(withdrawalBundle.items[0].body.envelope, first.digest);
  const checked = authenticateWithdrawal(data.context('office'), withdrawalBundle.items[0]);
  assert.equal(checked.body.operation, 'recall-wrong');
  assert.equal(checked.body.envelope, first.digest);
  assert.throws(() => authenticateWithdrawal(data.context('review'), withdrawalBundle.items[0]),
    { code: 'route-endpoint' });

  // Withdrawal reaches the receiver before the original: immediate signed result.
  const imported = receiver.receiveWithdrawals(withdrawalBundle);
  const receipt = imported.withdrawalReceipts.items[0];
  assert.equal(receipt.body.status, 'blocking');
  assert.equal(receipt.body.withdrawal, filed.digest);
  assert.equal(receiver.withdrawal(ROUTE, 1).receipt.status, 'blocking');
  assert.equal(receiver.withdrawal(ROUTE, 1).target.outcome, 'not-received');

  // The withdrawal itself is re-sent once; the receiver restores the same receipt.
  const resent = receiver.receiveWithdrawals(withdrawalBundle);
  assert.deepEqual(resent.withdrawalReceipts.items[0], receipt);
  assert.deepEqual(resent.withdrawals[0], { route: ROUTE, sequence: 1, status: 'blocking', duplicate: true });

  data.advance(100);
  // The corrected revision is a fresh dispatch at the next chain position; the
  // wrong content never landed, so the same reference/revision posts cleanly.
  const corrected = issue(sender, 'corrected-seal', entry('gate-order', {
    revision: 1, observedAt: NOW + 100, summary: 'CORRECT sealed revision instruction',
  }));
  const continuing = issue(sender, 'continue-matter', entry('continuing-matter', {
    summary: 'Another legitimate item that must keep moving',
  }));
  const [envelopeOne, envelopeTwo, envelopeThree] = sender.outgoing(ROUTE).items;
  assert.equal(envelopeTwo.header.sequence, corrected.sequence);
  assert.equal(envelopeThree.header.sequence, continuing.sequence);

  // Original arrives and is settled under the recorded withdrawal.
  const firstDelivery = receiver.receive(pack('envelopes', [envelopeOne]));
  const withdrawnProof = firstDelivery.confirmations.items[0];
  assert.equal(withdrawnProof.body.sequence, 1);
  assert.equal(withdrawnProof.body.envelope, first.digest);
  assert.equal(withdrawnProof.body.outcome, 'withdrawn');

  // The original is re-sent once and the terminal receipt is restored byte-for-byte.
  const originalReplay = receiver.receive(pack('envelopes', [envelopeOne]));
  assert.deepEqual(originalReplay.confirmations.items[0], withdrawnProof);

  const rest = receiver.receive(pack('envelopes', [envelopeTwo, envelopeThree]));
  assert.deepEqual(rest.confirmations.items.map(proof => proof.body.outcome), ['applied', 'applied']);

  // The wrong revision never became a notice; the corrected one is the record.
  assert.equal(receiver.notice(ROUTE, 'gate-order').entry.summary, 'CORRECT sealed revision instruction');
  assert.equal(receiver.notice(ROUTE, 'gate-order').entry.revision, 1);
  assert.equal(receiver.notice(ROUTE, 'gate-order').evidence.sequence, 2);
  assert.equal(receiver.notice(ROUTE, 'continuing-matter').evidence.sequence, 3);
  assert.equal(receiver.position(ROUTE, 1).outcome, 'withdrawn');
  assert.equal(receiver.notice(ROUTE, 'wrong-seal'), null);

  // Return both the envelope receipts and the withdrawal receipt to the sender.
  const allProofs = pack('confirmations', [withdrawnProof, ...rest.confirmations.items]);
  const confirmed = sender.confirm(allProofs);
  assert.equal(confirmed.confirmed[0].through, 3);
  const withdrawalAck = sender.confirmWithdrawals(imported.withdrawalReceipts);
  assert.deepEqual(withdrawalAck.receipts, [
    { route: ROUTE, sequence: 1, status: 'blocking', duplicate: false },
  ]);
  const withdrawalAckAgain = sender.confirmWithdrawals(imported.withdrawalReceipts);
  assert.equal(withdrawalAckAgain.receipts[0].duplicate, true);

  // Current todos agree with the receiver's original records position by position.
  assert.equal(sender.outgoing(ROUTE).items.length, 0);
  assert.equal(sender.route(ROUTE).sentThrough, 3);
  assert.equal(sender.route(ROUTE).confirmedThrough, 3);
  assert.equal(receiver.route(ROUTE).processedThrough, 3);
  for (const sequence of [1, 2, 3]) {
    const fromSender = sender.position(ROUTE, sequence);
    const fromReceiver = receiver.position(ROUTE, sequence);
    assert.equal(fromSender.digest, fromReceiver.digest);
    assert.equal(fromSender.confirmed.outcome, fromReceiver.outcome);
  }
  const senderWithdrawal = sender.withdrawal(ROUTE, 1);
  assert.equal(senderWithdrawal.receipt.status, 'blocking');
  assert.equal(senderWithdrawal.target.confirmedOutcome, 'withdrawn');
  const queue = sender.queue(ROUTE);
  assert.equal(queue.positions.every(position => position.status === 'confirmed'), true);
  assert.equal(queue.positions[0].withdrawal.state, 'acknowledged');
  assert.equal(queue.positions[0].withdrawal.status, 'blocking');

  // Ledger verification covers the new tables on both stations.
  const senderVerify = sender.verify();
  const receiverVerify = receiver.verify();
  assert.equal(senderVerify.totals.find(item => item.route === ROUTE).withdrawals, 1);
  assert.equal(receiverVerify.totals.find(item => item.route === ROUTE).withdrawals, 1);
  assert.deepEqual(receiver.verify(receiverVerify.audit.head), receiverVerify);
  assert.deepEqual(sender.verify(senderVerify.audit.head), senderVerify);
  const receiverEvents = receiver.audit(ROUTE, 0, 128).events.map(event => event.event);
  assert.ok(receiverEvents.includes('withdrawal-received'));
  assert.ok(receiverEvents.includes('withdrawal-decided'));
  assert.ok(receiverEvents.includes('decided'));
  const senderEvents = sender.audit(ROUTE, 0, 128).events.map(event => event.event);
  assert.ok(senderEvents.includes('withdrawal-issued'));
  assert.ok(senderEvents.includes('withdrawal-confirmed'));

  // A different legitimate link on the same sender keeps processing independently.
  issue(sender, 'review-continue', entry('review-matter'), { route: SECOND });
  const reviewDelivery = other.receive(sender.outgoing(SECOND));
  assert.equal(reviewDelivery.confirmations.items[0].body.outcome, 'applied');
  assert.equal(other.route(SECOND).processedThrough, 1);
  assert.equal(other.notice(SECOND, 'review-matter').entry.reference, 'review-matter');
});

test('withdrawal against a buffered position missing predecessors is queryable and blocks on release', t => {
  const data = scenario(t, { maxGap: 4 });
  const { sender, receiver, pack } = data;

  issue(sender, 'predecessor-op', entry('predecessor-matter', { summary: 'Legitimate lower sequence' }));
  issue(sender, 'buffered-wrong-op', entry('buffered-wrong', { summary: 'Wrong item stuck in the gap' }));
  const [predecessor, target] = sender.outgoing(ROUTE).items;

  const parked = receiver.receive(pack('envelopes', [target]));
  assert.deepEqual(parked.buffered, [{ route: ROUTE, sequence: 2 }]);
  assert.equal(parked.confirmations.items.length, 0);
  assert.equal(receiver.position(ROUTE, 2).outcome, 'waiting-for-predecessor');

  sender.withdraw(withdrawalRequest(2, 'recall-buffered'));
  const withdrawalBundle = sender.withdrawals(ROUTE);
  const imported = receiver.receiveWithdrawals(withdrawalBundle);
  assert.equal(imported.withdrawalReceipts.items[0].body.status, 'blocking');

  const view = receiver.withdrawal(ROUTE, 2);
  assert.equal(view.receipt.status, 'blocking');
  assert.equal(view.target.outcome, 'waiting-for-predecessor');
  assert.equal(view.target.heldDigest, digest(target));
  assert.equal(view.envelope, digest(target));

  // Re-sending the withdrawal while buffered returns the same decision.
  const again = receiver.receiveWithdrawals(withdrawalBundle);
  assert.deepEqual(again.withdrawalReceipts.items[0], imported.withdrawalReceipts.items[0]);

  // The missing predecessor arrives and the settle loop releases the buffer:
  // predecessor applies, the withdrawn target closes without posting.
  const released = receiver.receive(pack('envelopes', [predecessor]));
  assert.deepEqual(released.confirmations.items.map(proof =>
    [proof.body.sequence, proof.body.outcome]), [[1, 'applied'], [2, 'withdrawn']]);
  assert.equal(receiver.notice(ROUTE, 'predecessor-matter').evidence.sequence, 1);
  assert.equal(receiver.notice(ROUTE, 'buffered-wrong'), null);
  assert.equal(receiver.position(ROUTE, 2).outcome, 'withdrawn');
  assert.equal(receiver.withdrawal(ROUTE, 2).target.outcome, 'withdrawn');
  assert.equal(receiver.verify().totals.find(item => item.route === ROUTE).withdrawals, 1);
});

test('withdrawal after registration reports what the receiver adopted and the correction proceeds', t => {
  const data = scenario(t);
  const { sender, receiver, pack } = data;

  const wrongEntry = entry('gate-order', { revision: 1, summary: 'WRONG registered revision' });
  issue(sender, 'wrong-registered', wrongEntry);
  const delivered = receiver.receive(sender.outgoing(ROUTE));
  const appliedProof = delivered.confirmations.items[0];
  assert.equal(appliedProof.body.outcome, 'applied');

  // The receipt is still on the road: the sender has no terminal fact locally.
  assert.equal(sender.position(ROUTE, 1).confirmed, null);
  assert.equal(sender.outgoing(ROUTE).items.length, 1);
  assert.equal(sender.queue(ROUTE).positions[0].status, 'awaiting-confirmation');

  sender.withdraw(withdrawalRequest(1, 'recall-late'));
  const withdrawalBundle = sender.withdrawals(ROUTE);
  const imported = receiver.receiveWithdrawals(withdrawalBundle);
  const body = imported.withdrawalReceipts.items[0].body;
  assert.equal(body.status, 'already-applied');
  assert.equal(body.targetOutcome, 'applied');
  assert.equal(body.adoptedRevision, 1);
  assert.equal(body.adoptedChecksum, digest(wrongEntry));

  // The happened acceptance and the stored notice are not rewritten.
  assert.equal(receiver.notice(ROUTE, 'gate-order').entry.summary, 'WRONG registered revision');
  const resent = receiver.receiveWithdrawals(withdrawalBundle);
  assert.deepEqual(resent.withdrawalReceipts.items[0], imported.withdrawalReceipts.items[0]);

  // The lost envelope receipt is recovered from the receiver's confirmation pages.
  const page = receiver.confirmations(ROUTE, 0, 32);
  assert.deepEqual(page.confirmations.items[0], appliedProof);
  assert.equal(sender.confirm(page.confirmations).confirmed[0].through, 1);
  assert.equal(sender.position(ROUTE, 1).confirmed.outcome, 'applied');

  const ack = sender.confirmWithdrawals(imported.withdrawalReceipts);
  assert.equal(ack.receipts[0].status, 'already-applied');
  const view = sender.withdrawal(ROUTE, 1);
  assert.equal(view.receipt.status, 'already-applied');
  assert.equal(view.receipt.adoptedChecksum, digest(wrongEntry));
  assert.equal(view.target.confirmedOutcome, 'applied');

  // Having confirmed what was actually adopted, the sender submits a correction
  // as the next revision; the old revision stays queryable as the historical fact.
  data.advance(100);
  issue(sender, 'correction-rev2', entry('gate-order', {
    revision: 2, round: 'follow-up', observedAt: NOW + 100,
    summary: 'CORRECT correction revision 2',
  }));
  const correctedDelivery = receiver.receive(sender.outgoing(ROUTE));
  assert.deepEqual(correctedDelivery.confirmations.items.map(p => p.body.outcome), ['applied']);
  assert.equal(receiver.notice(ROUTE, 'gate-order').entry.revision, 2);
  assert.equal(receiver.notice(ROUTE, 'gate-order').entry.summary, 'CORRECT correction revision 2');
  const historical = receiver.notice(ROUTE, 'gate-order', 1);
  assert.equal(historical.entry.summary, 'WRONG registered revision');
  assert.equal(historical.evidence.sequence, 1);

  issue(sender, 'routine-after-correction', entry('routine-matter'));
  const routineDelivery = receiver.receive(sender.outgoing(ROUTE));
  assert.equal(routineDelivery.confirmations.items[0].body.outcome, 'applied');

  sender.confirm(pack('confirmations', [
    ...correctedDelivery.confirmations.items, ...routineDelivery.confirmations.items,
  ]));
  assert.equal(sender.route(ROUTE).confirmedThrough, 3);
  assert.equal(receiver.verify().totals.find(item => item.route === ROUTE).openNotices, 2);
  const decided = receiver.audit(ROUTE, 0, 128).events.filter(event => event.event === 'withdrawal-decided');
  assert.equal(decided[0].outcome, 'already-applied');
  assert.equal(sender.verify().totals.find(item => item.route === ROUTE).withdrawals, 1);
  assert.equal(receiver.verify().totals.find(item => item.route === ROUTE).withdrawals, 1);
});

test('withdrawal scope is the exact sealed digest and only the authorized sender can file it', t => {
  const data = scenario(t);
  const { sender, receiver, other } = data;

  issue(sender, 'scope-one', entry('scope-one'));
  assert.throws(() => receiver.withdraw(withdrawalRequest(1, 'by-receiver')), { code: 'route-endpoint' });

  const filed = sender.withdraw(withdrawalRequest(1, 'legitimate-recall'));
  const bundle = sender.withdrawals(ROUTE);
  assert.throws(() => other.receiveWithdrawals(bundle), { code: 'route-endpoint' });

  const tampered = structuredClone(bundle.items[0]);
  tampered.body.reason = 'forged reason';
  assert.throws(() => receiver.receiveWithdrawals(data.pack('withdrawals', [tampered])),
    { code: 'invalid-withdrawal-signature' });
  assert.equal(receiver.route(ROUTE).processedThrough, 0);

  assert.throws(() => sender.withdraw(withdrawalRequest(99, 'missing-target')),
    { code: 'unknown-sequence' });

  // The original is registered first. A validly signed withdrawal that names a
  // different envelope digest is out of scope for the held position.
  const delivered = receiver.receive(sender.outgoing(ROUTE));
  assert.equal(delivered.confirmations.items[0].body.outcome, 'applied');
  const signer = data.context('village');
  const route = signer.trusted.routes.get(ROUTE);
  const wrongDigest = makeWithdrawal(signer, route, {
    sequence: 1, envelope: 'a'.repeat(64), operation: 'digest-mismatch',
    reason: 'scope probe', requestedAt: data.clock(),
  });
  const mismatch = receiver.receiveWithdrawals(data.pack('withdrawals', [wrongDigest.document]));
  assert.equal(mismatch.withdrawalReceipts.items[0].body.status, 'target-conflict');
  assert.equal(receiver.notice(ROUTE, 'scope-one').entry.reference, 'scope-one');

  // A second, different withdrawal document for the same position is rejected.
  const conflicting = makeWithdrawal(signer, route, {
    sequence: 1, envelope: filed.envelope, operation: 'conflicting-recall',
    reason: 'different request', requestedAt: data.clock(),
  });
  assert.throws(() => receiver.receiveWithdrawals(data.pack('withdrawals', [conflicting.document])),
    { code: 'withdrawal-conflict' });
  assert.equal(receiver.verify().audit.events > 0, true);
});

test('withdrawal requests and signed receipts survive closing and reopening both stations', t => {
  const data = scenario(t);
  const { sender, receiver } = data;
  issue(sender, 'restart-wrong', entry('restart-gate'));
  sender.withdraw(withdrawalRequest(1, 'recall-restart'));
  const withdrawalBundle = sender.withdrawals(ROUTE);
  const imported = receiver.receiveWithdrawals(withdrawalBundle);
  sender.confirmWithdrawals(imported.withdrawalReceipts);

  const receiptFingerprint = digest(imported.withdrawalReceipts.items[0]);
  data.close('village');
  data.close('office');
  data.advance(50);
  const restartedSender = data.open('village');
  const restartedReceiver = data.open('office');

  assert.equal(restartedSender.withdrawal(ROUTE, 1).receipt.digest, receiptFingerprint);
  assert.equal(restartedSender.withdrawal(ROUTE, 1).receipt.status, 'blocking');
  assert.equal(restartedReceiver.withdrawal(ROUTE, 1).receipt.status, 'blocking');
  const reexported = restartedSender.withdrawals(ROUTE);
  assert.equal(digest(reexported.items[0]), digest(withdrawalBundle.items[0]));

  // After restart the original finally arrives and is still blocked by the
  // persisted withdrawal; the ledger verifies across the reopen.
  const delivered = restartedReceiver.receive(restartedSender.outgoing(ROUTE));
  assert.equal(delivered.confirmations.items[0].body.outcome, 'withdrawn');
  restartedSender.confirm(delivered.confirmations);
  assert.equal(restartedSender.position(ROUTE, 1).confirmed.outcome, 'withdrawn');
  assert.equal(restartedReceiver.notice(ROUTE, 'restart-gate'), null);
  assert.equal(restartedSender.verify().totals.find(item => item.route === ROUTE).withdrawals, 1);
  assert.equal(restartedReceiver.verify().totals.find(item => item.route === ROUTE).withdrawals, 1);
});

test('public CLI drives withdrawal, receipt recovery and queries with permission-bound files', t => {
  const data = scenario(t);
  const publicPath = join(data.folder, 'directory.json');
  const credentials = Object.fromEntries(['village', 'office'].map(name =>
    [name, join(data.folder, `${name}.credentials.json`)]));
  writeFileSync(publicPath, serialize(data.document));
  for (const [name, path] of Object.entries(credentials)) {
    writeFileSync(path, serialize(data.credentials[name]), { mode: 0o600 });
  }
  const args = name => ['--db', join(data.folder, `cli-${name}.db`), '--directory', publicPath,
    '--credentials', credentials[name]];
  const run = (name, command, extra = []) => tool([command, ...args(name), ...extra]);

  assert.equal(run('village', 'init').status, 0);
  assert.equal(run('office', 'init').status, 0);

  const issuePath = join(data.folder, 'cli-issue.json');
  writeFileSync(issuePath, serialize({ route: ROUTE, operation: 'cli-wrong',
    entry: entry('cli-gate', { observedAt: 0, summary: 'CLI wrong revision' }) }));
  const issued = run('village', 'issue', ['--input', issuePath]);
  assert.equal(issued.json.sequence, 1);

  const withdrawPath = join(data.folder, 'cli-withdraw.json');
  writeFileSync(withdrawPath, serialize(withdrawalRequest(1, 'cli-recall', 'wrong-revision')));
  const withdrawn = run('village', 'withdraw', ['--input', withdrawPath]);
  assert.equal(withdrawn.status, 0);
  assert.equal(withdrawn.json.sequence, 1);

  const wb = run('village', 'withdrawals', ['--route', ROUTE]);
  assert.equal(wb.json.kind, 'withdrawals');
  assert.equal(wb.json.items.length, 1);
  assert.equal(withdrawn.json.digest, digest(wb.json.items[0]));
  const wbPath = join(data.folder, 'withdrawal-bundle.json');
  writeFileSync(wbPath, JSON.stringify(wb.json));

  const received = run('office', 'receive', ['--input', wbPath]);
  assert.equal(received.status, 0);
  assert.equal(received.json.withdrawalReceipts.items[0].body.status, 'blocking');
  const receiptPath = join(data.folder, 'withdrawal-receipts.json');
  writeFileSync(receiptPath, JSON.stringify(received.json.withdrawalReceipts));

  // The generic confirm command dispatches withdrawal receipts by bundle kind.
  const confirmed = run('village', 'confirm', ['--input', receiptPath]);
  assert.equal(confirmed.json.receipts[0].status, 'blocking');
  const confirmedAgain = run('village', 'confirm-withdrawals', ['--input', receiptPath]);
  assert.equal(confirmedAgain.json.receipts[0].duplicate, true);

  const officeView = run('office', 'withdrawal', ['--route', ROUTE, '--sequence', '1']);
  assert.equal(officeView.json.receipt.status, 'blocking');
  assert.equal(officeView.json.target.outcome, 'not-received');
  const senderView = run('village', 'withdrawal', ['--route', ROUTE, '--sequence', '1']);
  assert.equal(senderView.json.receipt.status, 'blocking');
  assert.equal(senderView.json.target.confirmedOutcome, null);
  const recovered = run('office', 'withdrawal-receipts', ['--route', ROUTE]);
  assert.equal(recovered.json.withdrawalReceipts.items.length, 1);

  const outgoing = run('village', 'outgoing', ['--route', ROUTE]);
  const envelopePath = join(data.folder, 'envelope-bundle.json');
  writeFileSync(envelopePath, JSON.stringify(outgoing.json));
  const delivered = run('office', 'receive', ['--input', envelopePath]);
  assert.equal(delivered.json.confirmations.items[0].body.outcome, 'withdrawn');
  const after = run('office', 'withdrawal', ['--route', ROUTE, '--sequence', '1']);
  assert.equal(after.json.target.outcome, 'withdrawn');
  assert.equal(run('office', 'verify').status, 0);
  assert.equal(run('village', 'verify').status, 0);

  // The receiver station is not an authorized sender for this route.
  const forbidden = run('office', 'withdraw', ['--input', withdrawPath]);
  assert.equal(forbidden.status, 1);
  assert.equal(forbidden.error.code, 'route-endpoint');
});
