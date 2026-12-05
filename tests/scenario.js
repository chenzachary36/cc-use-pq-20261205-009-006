import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { directory, stationSecrets } from '../contract/directory.js';
import { createStation, station } from '../office/station.js';
import { bundle } from '../transport/bundle.js';

export const ROUTE = 'village-to-office';
export const SECOND = 'village-to-review';
export const NOW = 1_800_000_000_000;

export function scenario(test, overrides = {}) {
  const folder = mkdtempSync(join(tmpdir(), 'visit-exchange-test-'));
  const names = ['village', 'office', 'review'];
  const pairs = Object.fromEntries(names.map(name => [name, generateKeyPairSync('ed25519')]));
  const routes = [[ROUTE, 'office'], [SECOND, 'review']].map(([name, receiver]) => ({
    name, sender: 'village', receiver, kinds: ['visit-note', 'service-request'], classes: ['field'],
    lifetimeMs: 90_000, futureSkewMs: 1000, maxGap: 2, maxOpen: 5, ...overrides,
  }));
  const secure = Object.fromEntries(routes.map(route => [route.name, randomBytes(32).toString('base64url')]));
  const document = {
    version: 1, network: 'sample-territory', routes,
    stations: names.map(name => ({ name, publicKey: pairs[name].publicKey.export({ format: 'der', type: 'spki' }).toString('base64url') })),
  };
  const credentials = Object.fromEntries(names.map(name => [name, {
    station: name,
    privateKey: pairs[name].privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64url'),
    routeKeys: routes.filter(route => [route.sender, route.receiver].includes(name))
      .map(({ name: route }) => ({ route, key: secure[route] })),
  }]));
  const opened = new Map();
  let time = NOW;
  const clock = () => time;
  const paths = Object.fromEntries(names.map(name => [name, join(folder, name + '.db')]));
  const open = name => {
    if (opened.has(name)) return opened.get(name);
    const api = station(paths[name], document, credentials[name], clock);
    opened.set(name, api);
    return api;
  };
  const close = name => {
    opened.get(name)?.close();
    opened.delete(name);
  };
  test.after(() => {
    for (const name of names) close(name);
    rmSync(folder, { recursive: true, force: true });
  });
  for (const name of names) createStation(paths[name], document, credentials[name], clock);
  return {
    folder, document, credentials, paths, open, close, clock,
    advance: by => { time += by; },
    setTime: value => { time = value; },
    sender: open('village'), receiver: open('office'), other: open('review'),
    context(name) {
      const trusted = directory(document);
      return { trusted, local: stationSecrets(credentials[name], trusted) };
    },
    pack: (kind, items) => bundle(document.network, kind, items),
  };
}

export function entry(reference = 'lane-lights', overrides = {}) {
  return {
    reference, revision: 1, kind: 'service-request', classification: 'field', round: 'initial', observedAt: NOW,
    summary: 'Sample notice about lighting at a fictional location', ...overrides,
  };
}

export function issue(api, operation, record = entry(), extras = {}) {
  return api.issue({ route: ROUTE, operation, entry: record, ...extras });
}
