import { choose, list, requireThat, serialize, shape } from '../contract/value.js';

export const MAX_ITEMS = 128;

export function bundle(network, kind, items) {
  return { version: 1, network, kind, items };
}

export function readBundle(context, raw, kind, authenticate, position) {
  shape(raw, ['version', 'network', 'kind', 'items'], 'transfer bundle');
  choose(raw.version, [1], 'transfer version');
  choose(raw.kind, [kind], 'transfer type');
  requireThat(raw.network === context.trusted.document.network, 'bundle-network', 'Bundle belongs to another network');
  const byPosition = new Map();
  for (const document of list(raw.items, 'transfer items', 0, MAX_ITEMS)) {
    const verified = authenticate(context, document);
    const { route, sequence } = position(verified);
    const key = `${route}/${sequence}`;
    const prior = byPosition.get(key);
    requireThat(!prior || prior.fingerprint === verified.fingerprint,
      'bundle-conflict', 'Bundle contains different authenticated items at the same position');
    byPosition.set(key, verified);
  }
  return [...byPosition.values()].sort((left, right) => {
    const a = position(left);
    const b = position(right);
    if (a.route !== b.route) return a.route < b.route ? -1 : 1;
    return a.sequence - b.sequence;
  });
}

export function transferText(document) {
  return `${serialize(document)}\n`;
}
