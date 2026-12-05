import { boundedTime, choose, digest, identifier, int, requireThat, shape, text } from './value.js';

export const KINDS = ['visit-note', 'service-request', 'follow-up'];
export const CLASSIFICATIONS = ['field', 'restricted'];
export const ROUNDS = ['initial', 'follow-up', 'review'];
export const MAX_NOTICE = 4096;

export function notice(raw) {
  shape(raw, ['reference', 'revision', 'kind', 'classification', 'round', 'observedAt', 'summary'], 'notice');
  const entry = {
    reference: identifier(raw.reference, 'notice reference'),
    revision: int(raw.revision, 'notice revision', 1),
    kind: choose(raw.kind, KINDS, 'notice kind'),
    classification: choose(raw.classification, CLASSIFICATIONS, 'classification'),
    round: choose(raw.round, ROUNDS, 'visit round'),
    observedAt: boundedTime(raw.observedAt, 'observation time'),
    summary: text(raw.summary, 'summary', 2400),
  };
  return entry;
}

export function allowed(route, entry) {
  return route.kinds.includes(entry.kind) && route.classes.includes(entry.classification);
}

export function disposition(previous, entry) {
  const checksum = digest(entry);
  if (!previous) {
    return entry.revision === 1
      ? { code: 'applied', checksum }
      : { code: 'revision-gap', checksum };
  }
  if (entry.revision < previous.revision) return { code: 'older-revision', checksum };
  if (entry.revision === previous.revision) {
    return { code: previous.checksum === checksum ? 'already-applied' : 'revision-conflict', checksum };
  }
  if (entry.revision !== previous.revision + 1) return { code: 'revision-gap', checksum };
  if (entry.kind !== previous.kind || entry.classification !== previous.classification) {
    return { code: 'identity-change', checksum };
  }
  if (ROUNDS.indexOf(entry.round) < ROUNDS.indexOf(previous.round) || entry.observedAt < previous.observedAt) {
    return { code: 'observation-regressed', checksum };
  }
  return { code: 'applied', checksum };
}

export function validateNoticeForSend(route, entry, now) {
  requireThat(allowed(route, entry), 'route-scope', 'Route does not carry this notice kind and classification');
  requireThat(entry.observedAt <= now, 'observation-time', 'Observation is later than dispatch');
}
