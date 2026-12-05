import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { directory, stationSecrets } from './directory.js';
import { identifier, list, requireThat, serialize, shape, unique } from './value.js';

function generateStation(name) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    name,
    publicKey: publicKey.export({ format: 'der', type: 'spki' }).toString('base64url'),
    privateKey: privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64url'),
  };
}

function provision(topology) {
  shape(topology, ['version', 'network', 'stations', 'routes'], 'provisioning topology');
  const names = unique(list(topology.stations, 'station names', 2, 128)
    .map(name => identifier(name, 'station')), name => name, 'station names');
  const stations = names.map(generateStation);
  const publicDirectory = directory({
    ...topology,
    stations: stations.map(({ name, publicKey }) => ({ name, publicKey })),
  });
  const keys = publicDirectory.document.routes.map(route => ({
    route, key: randomBytes(32).toString('base64url'),
  }));
  const local = stations.map(({ name, privateKey }) => {
    const routeKeys = keys.filter(({ route }) => route.sender === name || route.receiver === name)
      .map(({ route, key }) => ({ route: route.name, key }));
    requireThat(routeKeys.length > 0, 'unconnected-station', 'All provisioned stations need at least one route');
    const credentials = { station: name, privateKey, routeKeys };
    stationSecrets(credentials, publicDirectory);
    return credentials;
  });
  return { publicDirectory, local };
}

function writeNew(path, object) {
  writeFileSync(path, `${serialize(object)}\n`, { mode: 0o600, flag: 'wx' });
}

export function provisionDirectory(topology, destination) {
  const { publicDirectory, local } = provision(topology);
  // An incomplete run has no directory.json and must not be put into service.
  mkdirSync(destination, { mode: 0o700 });
  const files = [];
  for (const credentials of local) {
    const file = `${credentials.station}.credentials.json`;
    writeNew(join(destination, file), credentials);
    files.push({ station: credentials.station, file });
  }
  writeNew(join(destination, 'directory.json'), publicDirectory.document);
  return {
    directoryFile: 'directory.json',
    digest: publicDirectory.checksum,
    stations: files,
  };
}
