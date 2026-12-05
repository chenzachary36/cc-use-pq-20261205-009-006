import { closeSync, openSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { boundedTime, digest, GENESIS, requireThat } from '../contract/value.js';
import { APPLICATION, SCHEMA, VERSION } from './schema.js';

function binding(context) {
  const materials = [...context.local.routeKeys].sort(([left], [right]) => left < right ? -1 : 1);
  return digest(['visit-exchange.local-keys.v1', materials.map(([name, bytes]) => [name, bytes.toString('base64url')])]);
}

function connect(path, initialize = false) {
  // Opening an existing DB also refuses to create a missing or incorrectly named file.
  const file = openSync(path, initialize ? 'wx' : 'r+', 0o600);
  closeSync(file);
  const db = new DatabaseSync(path, { enableForeignKeyConstraints: true, enableDoubleQuotedStringLiterals: false });
  db.exec('PRAGMA busy_timeout = 3000; PRAGMA trusted_schema = OFF');
  return db;
}

export function initializeDatabase(path, context, now) {
  boundedTime(now, 'initialization time');
  const db = connect(path, true);
  try {
    db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; BEGIN IMMEDIATE');
    db.exec(`PRAGMA application_id = ${APPLICATION}; PRAGMA user_version = ${VERSION}; ${SCHEMA}`);
    db.prepare('INSERT INTO identity VALUES (1,?,?,?,?)').run(context.local.name, context.trusted.checksum, binding(context), now);
    const insert = db.prepare('INSERT INTO routes(name,side,head_digest) VALUES (?,?,?)');
    for (const route of context.trusted.routes.values()) {
      const station = context.local.name;
      if (route.sender === station) insert.run(route.name, 'sender', GENESIS);
      if (route.receiver === station) insert.run(route.name, 'receiver', GENESIS);
    }
    db.exec('COMMIT');
  } catch (error) {
    if (db.isTransaction) db.exec('ROLLBACK');
    throw error;
  } finally {
    db.close();
  }
}

export function openDatabase(path, context) {
  const db = connect(path);
  try {
    requireThat(db.prepare('PRAGMA application_id').get().application_id === APPLICATION &&
      db.prepare('PRAGMA user_version').get().user_version === VERSION,
    'database-version', 'Database is not a supported station ledger');
    const identity = db.prepare('SELECT station, directory, key_binding FROM identity WHERE singleton=1').get();
    requireThat(identity && identity.station === context.local.name && identity.directory === context.trusted.checksum &&
      identity.key_binding === binding(context), 'database-binding', 'Database does not belong to these station credentials and directory');
    db.exec('PRAGMA synchronous = FULL');
  } catch (error) {
    db.close();
    throw error;
  }
  const statements = new Map();
  const statement = sql => {
    if (!statements.has(sql)) statements.set(sql, db.prepare(sql));
    return statements.get(sql);
  };
  const query = {
    get: (sql, ...args) => statement(sql).get(...args),
    all: (sql, ...args) => statement(sql).all(...args),
    run: (sql, ...args) => statement(sql).run(...args),
  };
  function transaction(command, action) {
    db.exec(command);
    try {
      const response = action(query);
      db.exec('COMMIT');
      return response;
    } catch (error) {
      if (db.isTransaction) db.exec('ROLLBACK');
      throw error;
    }
  }
  return {
    read: action => transaction('BEGIN', action),
    write(now, action) {
      boundedTime(now, 'decision time');
      return transaction('BEGIN IMMEDIATE', q => {
        const clock = q.get('SELECT write_clock FROM identity WHERE singleton=1').write_clock;
        requireThat(now >= clock, 'clock-regressed', 'Station clock moved backwards since the last recorded operation');
        const result = action(q);
        q.run('UPDATE identity SET write_clock=? WHERE singleton=1', now);
        return result;
      });
    },
    close: () => db.close(),
  };
}

export function routeState(q, route) {
  const state = q.get('SELECT * FROM routes WHERE name=?', route.name);
  requireThat(state, 'route-state', 'Local route state is absent');
  return state;
}

export function stepRoute(q, route, previous, next) {
  requireThat(next.sequence === previous.head_seq + 1, 'route-state', 'Sequence advancement is not contiguous');
  const update = q.run('UPDATE routes SET head_seq=?, head_digest=? WHERE name=? AND head_seq=? AND head_digest=?',
    next.sequence, next.digest, route.name, previous.head_seq, previous.head_digest);
  requireThat(update.changes === 1, 'route-state', 'Sequence frontier no longer matches');
  return { ...previous, head_seq: next.sequence, head_digest: next.digest };
}
