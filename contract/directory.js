import { createPrivateKey, createPublicKey } from 'node:crypto';
import { binary, boundedTime, choose, digest, identifier, int, list, requireThat, shape, unique } from './value.js';
import { CLASSIFICATIONS, KINDS } from './notice.js';

const MINUTE = 60_000;
const DAY = 24 * 60 * MINUTE;

function checkedKey(value, label, kind) {
  const bytes = binary(value, kind === 'private' ? 48 : 44, label);
  let key;
  try {
    key = kind === 'private'
      ? createPrivateKey({ key: bytes, format: 'der', type: 'pkcs8' })
      : createPublicKey({ key: bytes, format: 'der', type: 'spki' });
  } catch {
    requireThat(false, 'invalid-key', `${label} is not a usable Ed25519 key`);
  }
  requireThat(key.asymmetricKeyType === 'ed25519', 'invalid-key', `${label} is not Ed25519`);
  const exported = key.export({ format: 'der', type: kind === 'private' ? 'pkcs8' : 'spki' });
  requireThat(exported.equals(bytes), 'invalid-key', `${label} is not in canonical form`);
  return key;
}

function peer(raw) {
  shape(raw, ['name', 'publicKey'], 'station');
  const name = identifier(raw.name, 'station');
  const key = checkedKey(raw.publicKey, 'station public key', 'public');
  return { name, publicKey: raw.publicKey, key };
}

function categories(raw, values, label) {
  return unique(list(raw, label, 1, values.length).map(value => choose(value, values, label)),
    value => value, label).sort();
}

function link(raw, peers) {
  shape(raw, ['name', 'sender', 'receiver', 'kinds', 'classes', 'lifetimeMs', 'futureSkewMs', 'maxGap', 'maxOpen'], 'route');
  const sender = identifier(raw.sender, 'sender');
  const receiver = identifier(raw.receiver, 'receiver');
  requireThat(sender !== receiver && peers.has(sender) && peers.has(receiver),
    'invalid-route', 'Route must connect two known and different stations');
  return {
    name: identifier(raw.name, 'route'), sender, receiver,
    kinds: categories(raw.kinds, KINDS, 'route kinds'),
    classes: categories(raw.classes, CLASSIFICATIONS, 'route classifications'),
    lifetimeMs: int(raw.lifetimeMs, 'route lifetime', MINUTE, 14 * DAY),
    futureSkewMs: int(raw.futureSkewMs, 'allowed clock lead', 0, 5 * MINUTE),
    maxGap: int(raw.maxGap, 'receive window gap', 1, 64),
    maxOpen: int(raw.maxOpen, 'send window', 1, 256),
  };
}

export function directory(raw) {
  shape(raw, ['version', 'network', 'stations', 'routes'], 'office directory');
  choose(raw.version, [1], 'directory version');
  const network = identifier(raw.network, 'network');
  const stations = unique(list(raw.stations, 'stations', 2, 128).map(peer), item => item.name, 'station names');
  unique(stations, item => item.publicKey, 'station public keys');
  const peers = new Map(stations.map(item => [item.name, item]));
  const routes = unique(list(raw.routes, 'routes', 1, 128).map(value => link(value, peers)), item => item.name, 'route names');
  const document = {
    version: 1, network,
    stations: stations.map(({ name, publicKey }) => ({ name, publicKey })).sort(byName),
    routes: routes.sort(byName),
  };
  return { document, checksum: digest(document), peers, routes: new Map(routes.map(entry => [entry.name, entry])) };
}

function byName(a, b) {
  return a.name < b.name ? -1 : a.name === b.name ? 0 : 1;
}

export function stationSecrets(raw, trusted) {
  shape(raw, ['station', 'privateKey', 'routeKeys'], 'station secrets');
  const name = identifier(raw.station, 'local station');
  requireThat(trusted.peers.has(name), 'invalid-station', 'Local station is absent from the directory');
  const key = checkedKey(raw.privateKey, 'local private key', 'private');
  const exported = createPublicKey(key).export({ format: 'der', type: 'spki' }).toString('base64url');
  requireThat(exported === trusted.peers.get(name).publicKey, 'station-key', 'Signing key does not belong to the local station');
  const entries = unique(list(raw.routeKeys, 'route secrets', 1, 128).map(entry => {
    shape(entry, ['route', 'key'], 'route secret');
    return { route: identifier(entry.route, 'route'), key: binary(entry.key, 32, 'route key') };
  }), item => item.route, 'route secrets');
  unique(entries, item => item.key.toString('hex'), 'route key material');
  const participating = [...trusted.routes.values()].filter(route => [route.sender, route.receiver].includes(name));
  const routeKeys = new Map(entries.map(entry => [entry.route, entry.key]));
  requireThat(participating.length === entries.length && participating.every(route => routeKeys.has(route.name)),
    'route-secrets', 'Secrets must match exactly the routes of this station');
  return { name, key, routeKeys };
}

export function routeFor(context, name, side) {
  const route = context.trusted.routes.get(identifier(name, 'route'));
  requireThat(route && route[side] === context.local.name, 'route-endpoint', 'This station cannot use that route in this direction');
  return route;
}

export function checkRouteClock(route, issuedAt, expiresAt) {
  boundedTime(issuedAt, 'issued at');
  boundedTime(expiresAt, 'expiry');
  requireThat(expiresAt > issuedAt && expiresAt - issuedAt <= route.lifetimeMs,
    'envelope-window', 'Envelope lifetime exceeds the route policy');
}

export function routeView(context, name) {
  const route = context.trusted.routes.get(identifier(name, 'route'));
  requireThat(route && (route.sender === context.local.name || route.receiver === context.local.name),
    'route-endpoint', 'Route does not belong to this station');
  return route;
}
