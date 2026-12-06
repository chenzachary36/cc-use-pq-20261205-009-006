import { directory, routeFor, stationSecrets } from '../contract/directory.js';
import { shape } from '../contract/value.js';
import { initializeDatabase, openDatabase } from '../storage/database.js';
import { exportOutgoing, importConfirmations, issue } from './dispatch.js';
import { exportConfirmations, importIncoming } from './intake.js';
import { inspectDispatchQueue } from './queue-report.js';
import { inspectNotice } from './register.js';
import { inspectPosition, inspectRoute, localAudit, verifyLedger } from './views.js';
import {
  exportWithdrawalReceipts, exportWithdrawals, importWithdrawalReceipts,
  importWithdrawals, inspectWithdrawal, withdrawRequest,
} from './withdrawal.js';

function establish(publicDirectory, privateCredentials) {
  const trusted = directory(publicDirectory);
  const local = stationSecrets(privateCredentials, trusted);
  return { trusted, local };
}

export function createStation(path, publicDirectory, privateCredentials, clock = Date.now) {
  const context = establish(publicDirectory, privateCredentials);
  initializeDatabase(path, context, clock());
  return { station: context.local.name, directory: context.trusted.checksum };
}

export function station(path, publicDirectory, privateCredentials, clock = Date.now) {
  const context = establish(publicDirectory, privateCredentials);
  const db = openDatabase(path, context);
  return Object.freeze({
    info: { station: context.local.name, directory: context.trusted.checksum },
    issue(request) {
      const fields = ['route', 'operation', 'entry'];
      if (request && Object.hasOwn(request, 'lifetime')) fields.push('lifetime');
      shape(request, fields, 'dispatch request');
      return issue(db, context, request, clock());
    },
    withdraw(request) {
      const fields = ['route', 'operation', 'sequence'];
      if (request && Object.hasOwn(request, 'reason')) fields.push('reason');
      shape(request, fields, 'withdrawal request');
      return withdrawRequest(db, context, request, clock());
    },
    withdrawals: (name, after = 0, limit = 32) => exportWithdrawals(db, context, name, after, limit),
    receiveWithdrawals: raw => importWithdrawals(db, context, raw, clock()),
    confirmWithdrawals: raw => importWithdrawalReceipts(db, context, raw, clock()),
    withdrawal: (name, sequence) => inspectWithdrawal(db, context, name, sequence),
    withdrawalReceipts: (name, after = 0, limit = 32) =>
      exportWithdrawalReceipts(db, context, name, after, limit),
    outgoing: (name, limit = 32, after = 0) => exportOutgoing(db, context, name, limit, after),
    queue: (name, after = 0, limit = 32) => inspectDispatchQueue(db, context, name, after, limit, clock()),
    receive: raw => importIncoming(db, context, raw, clock()),
    confirmations: (name, after = 0, limit = 32) => exportConfirmations(db, context, name, after, limit),
    confirm: raw => importConfirmations(db, context, raw, clock()),
    route: name => inspectRoute(db, context, name),
    position: (name, sequence) => inspectPosition(db, context, name, sequence),
    notice(name, reference, revision = null) {
      const route = routeFor(context, name, 'receiver');
      return db.read(q => inspectNotice(q, route, reference, revision));
    },
    audit: (name = null, after = 0, limit = 32) => localAudit(db, context, name, after, limit),
    verify: (expectedHead = null) => verifyLedger(db, context, expectedHead),
    close: () => db.close(),
  });
}
