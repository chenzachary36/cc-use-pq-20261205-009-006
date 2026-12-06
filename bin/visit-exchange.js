import { closeSync, fstatSync, openSync, readSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { provisionDirectory } from '../contract/provision.js';
import { ContractError, MAX_INPUT, parse, requireThat } from '../contract/value.js';
import { createStation, station } from '../office/station.js';
import { transferText } from '../transport/bundle.js';

const OPTIONS = {
  db: { type: 'string' }, directory: { type: 'string' }, credentials: { type: 'string' },
  input: { type: 'string' }, output: { type: 'string' }, route: { type: 'string' }, sequence: { type: 'string' },
  after: { type: 'string' }, limit: { type: 'string' }, reference: { type: 'string' },
  revision: { type: 'string' }, head: { type: 'string' },
};
const COMMON = ['db', 'directory', 'credentials'];

function readDocument(path, label, privateFile = false) {
  const fd = openSync(path, 'r');
  try {
    const info = fstatSync(fd);
    requireThat(info.isFile() && info.size <= MAX_INPUT, 'document-size', `${label} must be a bounded regular file`);
    requireThat(!privateFile || process.platform === 'win32' || (info.mode & 0o077) === 0,
      'credential-permissions', 'Local credentials must be readable only by their owner');
    const data = Buffer.alloc(Math.min(info.size + 1, MAX_INPUT + 1));
    let offset = 0;
    while (offset < data.length) {
      const count = readSync(fd, data, offset, data.length - offset, offset);
      if (count === 0) break;
      offset += count;
    }
    requireThat(offset === info.size, 'input-changed', `${label} changed while being read`);
    let text;
    try {
      text = new TextDecoder('utf-8', { fatal: true }).decode(data.subarray(0, offset));
    } catch {
      throw new ContractError('invalid-encoding', `${label} is not valid UTF-8`);
    }
    return parse(text, label, MAX_INPUT);
  } finally {
    closeSync(fd);
  }
}

function count(value, label, fallback) {
  if (value === undefined) return fallback;
  requireThat(/^(0|[1-9][0-9]{0,15})$/u.test(value), 'invalid-number', `${label} must be an integer`);
  return Number(value);
}

const COMMANDS = {
  init: { fn: createStation },
  issue: { needed: ['input'], fn: (api, args) => api.issue(readDocument(args.input, 'dispatch request')) },
  withdraw: { needed: ['input'], fn: (api, args) => api.withdraw(readDocument(args.input, 'withdrawal request')) },
  withdrawals: { needed: ['route'], extra: ['after', 'limit'], fn: (api, args) => api.withdrawals(args.route,
    count(args.after, 'after', 0), count(args.limit, 'limit', 32)) },
  withdrawal: { needed: ['route', 'sequence'], fn: (api, args) => api.withdrawal(args.route, count(args.sequence, 'sequence')) },
  'withdrawal-receipts': { needed: ['route'], extra: ['after', 'limit'], fn: (api, args) => api.withdrawalReceipts(args.route,
    count(args.after, 'after', 0), count(args.limit, 'limit', 32)) },
  'confirm-withdrawals': { needed: ['input'], fn: (api, args) => api.confirmWithdrawals(readDocument(args.input, 'withdrawal receipts')) },
  outgoing: { needed: ['route'], extra: ['after', 'limit'], fn: (api, args) => api.outgoing(args.route,
    count(args.limit, 'limit', 32), count(args.after, 'after', 0)) },
  queue: { needed: ['route'], extra: ['after', 'limit'], fn: (api, args) => api.queue(args.route,
    count(args.after, 'after', 0), count(args.limit, 'limit', 32)) },
  receive: {
    needed: ['input'],
    fn: (api, args) => {
      const raw = readDocument(args.input, 'transfer bundle');
      return raw && raw.kind === 'withdrawals' ? api.receiveWithdrawals(raw) : api.receive(raw);
    },
  },
  confirmations: { needed: ['route'], extra: ['after', 'limit'], fn: (api, args) => api.confirmations(args.route,
    count(args.after, 'after', 0), count(args.limit, 'limit', 32)) },
  confirm: {
    needed: ['input'],
    fn: (api, args) => {
      const raw = readDocument(args.input, 'confirmations');
      return raw && raw.kind === 'withdrawal-receipts' ? api.confirmWithdrawals(raw) : api.confirm(raw);
    },
  },
  route: { needed: ['route'], fn: (api, args) => api.route(args.route) },
  position: { needed: ['route', 'sequence'], fn: (api, args) => api.position(args.route, count(args.sequence, 'sequence')) },
  notice: { needed: ['route', 'reference'], extra: ['revision'], fn: (api, args) => api.notice(args.route, args.reference,
    count(args.revision, 'revision', null)) },
  audit: { extra: ['route', 'after', 'limit'], fn: (api, args) => api.audit(args.route ?? null,
    count(args.after, 'after', 0), count(args.limit, 'limit', 32)) },
  verify: { extra: ['head'], fn: (api, args) => api.verify(args.head ?? null) },
};

function usage() {
  return 'Usage: node bin/visit-exchange.js provision --input TOPOLOGY --output NEW_DIRECTORY\n' +
    '       node bin/visit-exchange.js COMMAND --db PATH --directory PATH --credentials PATH\n' +
    `Commands: ${Object.keys(COMMANDS).join(', ')}\n`;
}

function commandLine(raw) {
  if (raw.length === 0 || raw[0] === '--help') {
    process.stdout.write(usage());
    return;
  }
  const [command, ...args] = raw;
  if (command === 'provision') {
    const { values } = parseArgs({ args, options: { input: OPTIONS.input, output: OPTIONS.output }, strict: true });
    requireThat(values.input && values.output, 'argument', 'Provisioning requires --input and --output');
    const topology = readDocument(values.input, 'provisioning topology');
    process.stdout.write(transferText(provisionDirectory(topology, values.output)));
    return;
  }
  requireThat(Object.hasOwn(COMMANDS, command), 'command', 'Use --help to list supported commands');
  const operation = COMMANDS[command];
  const { values } = parseArgs({ args, options: OPTIONS, strict: true });
  const required = [...COMMON, ...(operation.needed ?? [])];
  for (const option of required) requireThat(values[option], 'argument', `--${option} is required`);
  const permitted = new Set([...required, ...(operation.extra ?? [])]);
  for (const option of Object.keys(values)) requireThat(permitted.has(option), 'argument', `--${option} is not valid for ${command}`);
  const directory = readDocument(values.directory, 'office directory');
  const credentials = readDocument(values.credentials, 'station credentials', true);
  if (command === 'init') {
    process.stdout.write(transferText(operation.fn(values.db, directory, credentials)));
    return;
  }
  const api = station(values.db, directory, credentials);
  try {
    process.stdout.write(transferText(operation.fn(api, values)));
  } finally {
    api.close();
  }
}

try {
  commandLine(process.argv.slice(2));
} catch (error) {
  // Avoid including local paths, contents or unexpected database details in transfer output.
  const code = error.code ?? 'unexpected';
  const detail = error instanceof ContractError ? error.message : 'Local command or storage operation failed';
  process.stderr.write(transferText({ code, error: detail }));
  process.exitCode = 1;
}
