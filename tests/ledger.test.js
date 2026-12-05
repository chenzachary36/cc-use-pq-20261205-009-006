import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';
import { serialize } from '../contract/value.js';
import { createStation, station } from '../office/station.js';
import { entry, issue, NOW, ROUTE, SECOND, scenario } from './scenario.js';

const CLI = fileURLToPath(new URL('../bin/visit-exchange.js', import.meta.url));

function tool(args) {
  const result = spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf-8', timeout: 5000 });
  if (result.error) throw result.error;
  const json = result.status === 0 ? JSON.parse(result.stdout) : null;
  const diagnostics = result.stderr.split('\n').filter(line => line.startsWith('{'));
  if (result.status !== 0) assert.equal(diagnostics.length, 1, result.stderr);
  const error = result.status === 0 ? null : JSON.parse(diagnostics[0]);
  return { status: result.status, json, error };
}

function change(path, sql, ...parameters) {
  const db = new DatabaseSync(path);
  try {
    assert.equal(db.prepare(sql).run(...parameters).changes, 1);
  } finally {
    db.close();
  }
}

test('station directory, local secrets and database identity are bound on reopen', t => {
  const data = scenario(t);
  assert.throws(() => station(data.paths.office, data.document, data.credentials.village), { code: 'database-binding' });
  const foreign = structuredClone(data.document);
  foreign.network = 'foreign-network';
  assert.throws(() => station(data.paths.office, foreign, data.credentials.office), { code: 'database-binding' });
  const wrongKey = structuredClone(data.credentials.office);
  wrongKey.routeKeys[0].key = randomBytes(32).toString('base64url');
  assert.throws(() => station(data.paths.office, data.document, wrongKey), { code: 'database-binding' });
  assert.throws(() => createStation(data.paths.office, data.document, data.credentials.office), { code: 'EEXIST' });
  assert.throws(() => station(join(data.folder, 'missing.db'), data.document, data.credentials.office), { code: 'ENOENT' });
  const empty = join(data.folder, 'empty.db');
  writeFileSync(empty, '');
  assert.throws(() => station(empty, data.document, data.credentials.office), { code: 'database-version' });
  if (process.platform !== 'win32') assert.equal(statSync(data.paths.office).mode & 0o777, 0o600);
  assert.equal(data.receiver.verify().audit.events, 0);
});

test('operation retries validate immutable content and lifetime with concurrent handles', t => {
  const data = scenario(t);
  const same = station(data.paths.village, data.document, data.credentials.village, data.clock);
  try {
    const first = issue(data.sender, 'first-operation', entry(), { lifetime: 5000 });
    data.advance(2000);
    const repeated = issue(same, 'first-operation', entry(), { lifetime: 5000 });
    assert.deepEqual(repeated, { ...first, duplicate: true });
    assert.throws(() => issue(same, 'first-operation', entry(), { lifetime: 6000 }), { code: 'operation-conflict' });
    assert.throws(() => issue(same, 'first-operation', entry('different'), { lifetime: 5000 }), { code: 'operation-conflict' });
    assert.equal(issue(same, 'distinct-operation').sequence, 2);
    const [before, after] = data.sender.outgoing(ROUTE).items;
    assert.equal(before.header.issuedAt, NOW);
    assert.equal(before.header.expiresAt, NOW + 5000);
    assert.equal(after.header.previous, first.digest);
    assert.equal(data.sender.audit().events.length, 2);
  } finally {
    same.close();
  }
});

test('a regressing clock cannot mutate queues or handcraft late receipt deadlines', t => {
  const data = scenario(t);
  data.advance(4000);
  issue(data.sender, 'clock-driven', entry());
  const previous = data.sender.verify();
  data.setTime(NOW + 500);
  assert.throws(() => data.sender.queue(ROUTE), { code: 'clock-regressed' });
  assert.throws(() => issue(data.sender, 'clock-bad', entry('other')), { code: 'clock-regressed' });
  assert.deepEqual(data.sender.verify(), previous);
  assert.throws(() => data.receiver.receive(data.sender.outgoing(ROUTE)), { code: 'future-envelope' });
  assert.equal(data.receiver.route(ROUTE).processedThrough, 0);
  data.setTime(NOW + 3100);
  const delivered = data.receiver.receive(data.sender.outgoing(ROUTE));
  data.setTime(NOW + 4100);
  assert.equal(data.sender.confirm(delivered.confirmations).confirmed[0].through, 1);
});

test('read-only queues and activity pages preserve limits and exclude notice contents', t => {
  const data = scenario(t);
  issue(data.sender, 'private-summary', entry('first'), { lifetime: 50 });
  issue(data.sender, 'second-note', entry('second'));
  issue(data.sender, 'review-note', entry('review'), { route: SECOND });
  const original = data.sender.verify().audit;
  data.advance(100);
  const first = data.sender.queue(ROUTE, 0, 1);
  const second = data.sender.queue(ROUTE, first.next, 1);
  assert.equal(first.hasMore, true);
  assert.equal(second.hasMore, false);
  assert.equal(first.expiredUnconfirmed, 1);
  assert.equal(first.positions[0].status, 'expired-unconfirmed');
  assert.equal(first.positions[0].retransmit, true);
  assert.equal(second.positions[0].status, 'awaiting-confirmation');
  assert.ok(!serialize(first).includes(entry().summary));
  const page = data.sender.audit(ROUTE, 0, 1);
  assert.equal(page.events[0].route, ROUTE);
  assert.equal(page.hasMore, true);
  assert.equal(data.sender.audit(ROUTE, page.next, 1).events.length, 1);
  const other = data.sender.audit(SECOND, 0, 5);
  assert.equal(other.events.length, 1);
  assert.equal(other.events[0].route, SECOND);
  assert.ok(!serialize(page).includes('private-summary'));
  assert.deepEqual(data.sender.verify(original.head).audit, original);
});

test('ledger verification catches a changed applied record and its independent anchor', t => {
  const data = scenario(t);
  issue(data.sender, 'recorded');
  const result = data.receiver.receive(data.sender.outgoing(ROUTE));
  data.sender.confirm(result.confirmations);
  const verified = data.receiver.verify();
  assert.throws(() => data.receiver.verify('a'.repeat(64)), { code: 'audit-anchor' });
  data.close('office');
  change(data.paths.office, 'UPDATE notices SET entry=? WHERE route=? AND seq=?', serialize(entry('lane-lights', {
    summary: 'A different local draft',
  })), ROUTE, 1);
  const damaged = data.open('office');
  assert.throws(() => damaged.notice(ROUTE, 'lane-lights'), { code: 'notice-integrity' });
  assert.throws(() => damaged.verify(verified.audit.head), { code: 'ledger-notice' });
  assert.equal(data.sender.verify().totals[0].confirmed, 1);
});

test('audit checks its own recorded event content before cross-referencing delivery facts', t => {
  const data = scenario(t);
  issue(data.sender, 'queued-one');
  const result = data.receiver.receive(data.sender.outgoing(ROUTE));
  assert.equal(result.confirmations.items[0].body.outcome, 'applied');
  const target = data.receiver.verify();
  data.close('office');
  change(data.paths.office, "UPDATE audit SET outcome='expired' WHERE event='decided'");
  assert.throws(() => data.open('office').verify(target.audit.head), { code: 'audit-integrity' });
  assert.equal(data.open('office').position(ROUTE, 1).outcome, 'applied');
});

test('public CLI transfers a generated notice and handles file permission and command errors', t => {
  const data = scenario(t);
  const publicPath = join(data.folder, 'directory.json');
  const issuePath = join(data.folder, 'new-notice.json');
  const packetPath = join(data.folder, 'bundle.json');
  const proofPath = join(data.folder, 'proof.json');
  const credentials = Object.fromEntries(['village', 'office'].map(name => [name, join(data.folder, `${name}.credentials.json`)]));
  writeFileSync(publicPath, serialize(data.document));
  for (const [name, path] of Object.entries(credentials)) writeFileSync(path, serialize(data.credentials[name]), { mode: 0o600 });
  writeFileSync(issuePath, serialize({ route: ROUTE, operation: 'cli-issue', entry: entry('from-cli', { observedAt: 0 }) }));
  const args = name => ['--db', join(data.folder, `cli-${name}.db`), '--directory', publicPath, '--credentials', credentials[name]];
  const run = (name, command, extra = []) => tool([command, ...args(name), ...extra]);
  for (const name of Object.keys(credentials)) {
    const init = run(name, 'init');
    assert.equal(init.status, 0);
    assert.equal(init.json.station, name);
  }
  if (process.platform !== 'win32') {
    chmodSync(credentials.village, 0o644);
    assert.equal(run('village', 'route', ['--route', ROUTE]).error.code, 'credential-permissions');
    chmodSync(credentials.village, 0o600);
  }
  assert.equal(run('village', 'issue', ['--input', issuePath]).json.sequence, 1);
  const exported = run('village', 'outgoing', ['--route', ROUTE]);
  assert.equal(exported.json.items.length, 1);
  writeFileSync(packetPath, serialize(exported.json));
  const delivered = run('office', 'receive', ['--input', packetPath]);
  assert.equal(delivered.json.confirmations.items[0].body.outcome, 'applied');
  writeFileSync(proofPath, serialize(delivered.json.confirmations));
  const accepted = run('village', 'confirm', ['--input', proofPath]);
  assert.equal(accepted.json.confirmed[0].through, 1);
  assert.equal(run('office', 'notice', ['--route', ROUTE, '--reference', 'from-cli']).json.entry.reference, 'from-cli');
  assert.equal(run('office', 'verify').json.totals[0].committedPositions, 1);
  const invalid = run('village', 'verify', ['--input', packetPath]);
  assert.equal(invalid.status, 1);
  assert.equal(invalid.error.code, 'argument');
  assert.ok(!invalid.error.error.includes(packetPath));
});

test('offline provisioning keeps the station route keys local to assigned endpoints', t => {
  const data = scenario(t);
  const topology = { ...data.document, stations: data.document.stations.map(item => item.name) };
  const plans = join(data.folder, 'topology.json');
  const generated = join(data.folder, 'provisioned');
  writeFileSync(plans, serialize(topology));
  const args = ['provision', '--input', plans, '--output', generated];
  const result = tool(args);
  assert.equal(result.status, 0);
  assert.equal(result.json.stations.length, 3);
  const open = filename => JSON.parse(readFileSync(join(generated, filename), 'utf-8'));
  const publicDocument = open(result.json.directoryFile);
  const credentials = Object.fromEntries(result.json.stations.map(item => [item.station, open(item.file)]));
  assert.deepEqual(credentials.office.routeKeys.map(item => item.route), [ROUTE]);
  assert.deepEqual(credentials.review.routeKeys.map(item => item.route), [SECOND]);
  const villageKey = new Map(credentials.village.routeKeys.map(item => [item.route, item.key]));
  assert.equal(villageKey.get(ROUTE), credentials.office.routeKeys[0].key);
  assert.notEqual(villageKey.get(ROUTE), villageKey.get(SECOND));
  assert.ok(!JSON.stringify(result.json).includes(credentials.office.privateKey));
  assert.ok(!JSON.stringify(publicDocument).includes(villageKey.get(ROUTE)));
  const local = createStation(join(data.folder, 'new-office.db'), publicDocument, credentials.office, data.clock);
  assert.equal(local.directory, result.json.digest);
  assert.equal(tool(args).error.code, 'EEXIST');
  assert.deepEqual(open(result.json.directoryFile), publicDocument);
});
