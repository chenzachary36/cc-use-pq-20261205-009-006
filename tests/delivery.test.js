import assert from 'node:assert/strict';
import test from 'node:test';
import { makeEnvelope } from '../transport/seal.js';
import { entry, issue, NOW, ROUTE, SECOND, scenario } from './scenario.js';

test('a missing predecessor withholds intake and receipt until actual delivery after restart', t => {
  const data = scenario(t);
  const { sender, receiver, pack } = data;
  const first = issue(sender, 'phase-one', entry());
  data.advance(200);
  const second = issue(sender, 'phase-two', entry('lane-lights', { revision: 2, round: 'follow-up', observedAt: NOW + 100 }));
  const [before, after] = sender.outgoing(ROUTE).items;
  assert.equal(after.header.previous, first.digest);
  const partial = receiver.receive(pack('envelopes', [after, after]));
  assert.deepEqual(partial.buffered, [{ route: ROUTE, sequence: 2 }]);
  assert.equal(partial.confirmations.items.length, 0);
  assert.equal(receiver.position(ROUTE, 2).outcome, 'waiting-for-predecessor');
  assert.equal(receiver.notice(ROUTE, 'lane-lights'), null);
  data.close('office');
  const restarted = data.open('office');
  data.advance(300);
  assert.equal(restarted.route(ROUTE).waiting[0].digest, second.digest);
  const result = restarted.receive(pack('envelopes', [before]));
  const receipts = result.confirmations.items;
  assert.deepEqual(receipts.map(proof => proof.body.sequence), [1, 2]);
  assert.deepEqual(receipts.map(proof => proof.body.receivedAt), [NOW + 500, NOW + 200]);
  assert.deepEqual(receipts.map(proof => proof.body.decidedAt), [NOW + 500, NOW + 500]);
  assert.equal(restarted.notice(ROUTE, 'lane-lights').entry.revision, 2);
  assert.equal(restarted.notice(ROUTE, 'lane-lights', 1).evidence.sequence, 1);
  assert.equal(restarted.verify().totals[0].committedPositions, 2);
});

test('lost acknowledgement is restored byte-for-byte without a second delivery', t => {
  const data = scenario(t);
  const issued = issue(data.sender, 'one');
  const contents = data.sender.outgoing(ROUTE);
  const result = data.receiver.receive(contents);
  const original = result.confirmations.items[0];
  assert.equal(original.body.envelope, issued.digest);
  const saved = data.receiver.verify();
  data.close('village');
  data.close('office');
  data.advance(91_000);
  const sender = data.open('village');
  const receiver = data.open('office');
  assert.deepEqual(sender.outgoing(ROUTE), contents);
  assert.equal(sender.queue(ROUTE).positions[0].status, 'expired-unconfirmed');
  const retry = receiver.receive(sender.outgoing(ROUTE));
  assert.deepEqual(retry.confirmations.items[0], original);
  assert.deepEqual(receiver.verify(), saved);
  assert.equal(sender.confirm(retry.confirmations).receipts[0].duplicate, false);
  assert.equal(sender.confirm(retry.confirmations).receipts[0].duplicate, true);
  assert.equal(sender.position(ROUTE, 1).confirmed.outcome, 'applied');
  assert.equal(sender.queue(ROUTE).positions[0].status, 'confirmed');
  assert.equal(sender.outgoing(ROUTE).items.length, 0);
  assert.equal(receiver.notice(ROUTE, 'lane-lights').entry.revision, 1);
});

test('pending receipt holes retain the send window until contiguous acknowledgement', t => {
  const data = scenario(t, { maxOpen: 3 });
  for (let index = 1; index <= 3; index++) issue(data.sender, `op-${index}`, entry(`notice-${index}`));
  const received = data.receiver.receive(data.sender.outgoing(ROUTE));
  const receipts = received.confirmations.items;
  assert.equal(data.sender.confirm(data.pack('confirmations', receipts.slice(1))).confirmed[0].through, 0);
  assert.equal(data.sender.position(ROUTE, 3).confirmed.outcome, 'applied');
  assert.equal(data.sender.queue(ROUTE).availableSlots, 0);
  assert.equal(data.sender.queue(ROUTE).unconfirmed, 1);
  assert.deepEqual(data.sender.outgoing(ROUTE).items.map(item => item.header.sequence), [1]);
  assert.throws(() => issue(data.sender, 'fourth', entry('four')), { code: 'send-window' });
  const returned = data.receiver.confirmations(ROUTE, 0, 1);
  assert.equal(returned.next, 1);
  assert.equal(returned.hasMore, true);
  assert.equal(data.sender.confirm(returned.confirmations).confirmed[0].through, 3);
  assert.equal(issue(data.sender, 'fourth', entry('four')).sequence, 4);
  assert.equal(data.sender.verify().totals[0].confirmed, 3);
});

test('expiry during buffering prevents content delivery and still advances later valid chain', t => {
  const data = scenario(t);
  issue(data.sender, 'first', entry('first-record'));
  issue(data.sender, 'short', entry('short-record'), { lifetime: 150 });
  issue(data.sender, 'last', entry('last-record'));
  const [first, short, last] = data.sender.outgoing(ROUTE).items;
  data.advance(100);
  data.receiver.receive(data.pack('envelopes', [short, last]));
  data.advance(50);
  const response = data.receiver.receive(data.pack('envelopes', [first]));
  assert.deepEqual(response.confirmations.items.map(proof => proof.body.outcome), ['applied', 'expired', 'applied']);
  assert.equal(data.receiver.route(ROUTE).processedThrough, 3);
  assert.equal(data.receiver.notice(ROUTE, 'short-record'), null);
  assert.equal(data.receiver.notice(ROUTE, 'last-record').evidence.sequence, 3);
  data.sender.confirm(response.confirmations);
  assert.equal(data.sender.position(ROUTE, 2).confirmed.outcome, 'expired');
});

test('revision outcomes are distinct terminal results and accepted history remains queryable', t => {
  const data = scenario(t, { maxOpen: 12 });
  const original = entry();
  const second = entry('lane-lights', { revision: 2, round: 'follow-up', observedAt: NOW + 50 });
  const third = entry('lane-lights', { revision: 3, round: 'review', observedAt: NOW + 90 });
  data.advance(100);
  const submitted = [
    [entry('never-landed', { revision: 2 }), 'revision-gap'],
    [original, 'applied'],
    [original, 'already-applied'],
    [{ ...original, summary: 'Different draft of same revision' }, 'revision-conflict'],
    [third, 'revision-gap'],
    [{ ...second, kind: 'visit-note' }, 'identity-change'],
    [second, 'applied'],
    [{ ...third, observedAt: NOW + 49 }, 'observation-regressed'],
    [{ ...third, round: 'initial' }, 'observation-regressed'],
    [original, 'older-revision'],
    [third, 'applied'],
  ];
  for (const [index, [notice]] of submitted.entries()) issue(data.sender, `notice-${index}`, notice);
  const receiptBatch = data.receiver.receive(data.sender.outgoing(ROUTE));
  assert.deepEqual(receiptBatch.confirmations.items.map(proof => proof.body.outcome), submitted.map(item => item[1]));
  assert.equal(data.receiver.notice(ROUTE, 'never-landed'), null);
  assert.equal(data.receiver.notice(ROUTE, 'lane-lights', 1).evidence.sequence, 2);
  assert.equal(data.receiver.notice(ROUTE, 'lane-lights', 2).evidence.sequence, 7);
  assert.equal(data.receiver.notice(ROUTE, 'lane-lights').evidence.sequence, 11);
  assert.equal(data.sender.confirm(receiptBatch.confirmations).confirmed[0].through, 11);
  const result = data.receiver.verify();
  assert.equal(result.totals[0].openNotices, 1);
  assert.equal(result.totals[0].committedPositions, 11);
});

test('a broken buffered predecessor is quarantined while the valid lower sequence commits', t => {
  const data = scenario(t);
  const sent = issue(data.sender, 'first');
  issue(data.sender, 'second', entry('next-notice'));
  const [first, second] = data.sender.outgoing(ROUTE).items;
  const signer = data.context('village');
  const alternate = makeEnvelope(signer, signer.trusted.routes.get(ROUTE), entry('alternative'), {
    sequence: 2, previous: 'd'.repeat(64), issuedAt: NOW, expiresAt: NOW + 10_000,
  });
  data.receiver.receive(data.pack('envelopes', [alternate.packet]));
  const lower = data.receiver.receive(data.pack('envelopes', [first]));
  assert.equal(lower.confirmations.items.length, 1);
  assert.equal(lower.confirmations.items[0].body.envelope, sent.digest);
  assert.deepEqual(lower.discarded, [{ route: ROUTE, sequence: 2, digest: alternate.fingerprint, reason: 'chain-mismatch' }]);
  assert.equal(data.receiver.position(ROUTE, 2), null);
  assert.equal(data.receiver.notice(ROUTE, 'alternative'), null);
  assert.equal(data.receiver.receive(data.pack('envelopes', [second])).confirmations.items[0].body.outcome, 'applied');
  assert.equal(data.receiver.verify().totals[0].committedPositions, 2);
  assert.equal(data.receiver.audit().events.filter(item => item.event === 'chain-mismatch').length, 1);
});

test('gap cap, future timestamps, and mixed destinations stop an intake without partial writes', t => {
  const data = scenario(t);
  for (let index = 1; index <= 4; index++) issue(data.sender, `op-${index}`, entry(`draft-${index}`));
  const packets = data.sender.outgoing(ROUTE).items;
  assert.throws(() => data.receiver.receive(data.pack('envelopes', [packets[3]])), { code: 'receive-window' });
  issue(data.sender, 'second-link', entry('different-target'), { route: SECOND });
  const illegalBundle = data.pack('envelopes', [packets[0], data.sender.outgoing(SECOND).items[0]]);
  assert.throws(() => data.receiver.receive(illegalBundle), { code: 'route-endpoint' });
  assert.equal(data.receiver.route(ROUTE).processedThrough, 0);
  assert.equal(data.receiver.audit().events.length, 0);
  const signer = data.context('village');
  const lateDate = makeEnvelope(signer, signer.trusted.routes.get(ROUTE), entry('early-clock'), {
    sequence: 2, previous: packets[1].header.previous, issuedAt: NOW + 1001, expiresAt: NOW + 11_000,
  });
  assert.throws(() => data.receiver.receive(data.pack('envelopes', [packets[0], lateDate.packet])), { code: 'future-envelope' });
  assert.equal(data.receiver.route(ROUTE).processedThrough, 0);
  assert.equal(data.receiver.notice(ROUTE, 'draft-1'), null);
  assert.equal(data.receiver.receive(data.pack('envelopes', packets)).confirmations.items.length, 4);
});
