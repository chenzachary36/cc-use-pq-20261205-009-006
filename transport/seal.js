import { createCipheriv, createDecipheriv, randomBytes, sign, verify } from 'node:crypto';
import { checkRouteClock, routeFor } from '../contract/directory.js';
import { MAX_NOTICE, notice, validateNoticeForSend } from '../contract/notice.js';
import {
  binary, boundedTime, choose, ContractError, digest, digestId, int,
  parse, requireThat, serialize, shape,
} from '../contract/value.js';

const DOMAIN = 'visit-exchange.envelope.v1';
const CIPHER = 'aes-256-gcm';
const HEADER = ['version', 'directory', 'route', 'sender', 'receiver', 'sequence', 'previous', 'issuedAt', 'expiresAt'];
const WIRE = ['header', 'nonce', 'encrypted', 'tag', 'signature'];

function signingBytes(contents) {
  return Buffer.from(serialize([DOMAIN, contents]));
}

function associatedData(header) {
  return Buffer.from(serialize([DOMAIN, header]));
}

function validateHeader(raw, directory, route) {
  shape(raw, HEADER, 'envelope header');
  choose(raw.version, [1], 'envelope version');
  requireThat(raw.directory === directory.checksum, 'directory-binding', 'Envelope uses a different directory');
  requireThat(raw.sender === route.sender && raw.receiver === route.receiver,
    'envelope-endpoint', 'Envelope endpoints do not match the assigned route');
  int(raw.sequence, 'envelope sequence', 1);
  digestId(raw.previous, 'previous envelope digest');
  checkRouteClock(route, raw.issuedAt, raw.expiresAt);
  return raw;
}

export function makeEnvelope(context, route, input, send) {
  const entry = notice(input);
  validateNoticeForSend(route, entry, send.issuedAt);
  const header = validateHeader({
    version: 1, directory: context.trusted.checksum, route: route.name,
    sender: route.sender, receiver: route.receiver, ...send,
  }, context.trusted, route);
  const clear = Buffer.from(serialize(entry));
  requireThat(clear.length <= MAX_NOTICE, 'notice-size', 'Notice exceeds the encoded payload limit');
  const salt = randomBytes(12);
  const cipher = createCipheriv(CIPHER, context.local.routeKeys.get(route.name), salt);
  cipher.setAAD(associatedData(header));
  const encrypted = Buffer.concat([cipher.update(clear), cipher.final()]);
  const contents = {
    header, nonce: salt.toString('base64url'), encrypted: encrypted.toString('base64url'),
    tag: cipher.getAuthTag().toString('base64url'),
  };
  const signature = sign(null, signingBytes(contents), context.local.key).toString('base64url');
  const packet = { ...contents, signature };
  return { packet, fingerprint: digest(packet) };
}

export function authenticateEnvelope(context, raw, side = 'receiver') {
  shape(raw, WIRE, 'envelope');
  shape(raw.header, HEADER, 'envelope header');
  const route = routeFor(context, raw.header.route, side);
  const header = validateHeader(raw.header, context.trusted, route);
  const nonce = binary(raw.nonce, 12, 'envelope nonce');
  const encrypted = binary(raw.encrypted, 1, 'encrypted payload', MAX_NOTICE);
  const tag = binary(raw.tag, 16, 'authentication tag');
  const signatureBytes = binary(raw.signature, 64, 'envelope signature');
  const { signature, ...contents } = raw;
  const sender = context.trusted.peers.get(route.sender);
  requireThat(verify(null, signingBytes(contents), sender.key, signatureBytes),
    'invalid-signature', 'Envelope signature is not valid for the assigned sender');
  return { header, packet: raw, route, nonce, encrypted, tag, fingerprint: digest(raw) };
}

export function enforceArrival(item, now) {
  boundedTime(now, 'arrival time');
  requireThat(item.header.issuedAt <= now + item.route.futureSkewMs,
    'future-envelope', 'Envelope is too far ahead of the receiving clock');
}

export function unsealNotice(context, item) {
  const decipher = createDecipheriv(CIPHER, context.local.routeKeys.get(item.route.name), item.nonce);
  decipher.setAAD(associatedData(item.header));
  decipher.setAuthTag(item.tag);
  let clear;
  try {
    clear = Buffer.concat([decipher.update(item.encrypted), decipher.final()]);
  } catch {
    throw new ContractError('cannot-open', 'The packet failed authentication with the authorized route key');
  }
  let json;
  try {
    json = new TextDecoder('utf-8', { fatal: true }).decode(clear);
  } catch {
    throw new ContractError('invalid-payload', 'The packet does not contain a UTF-8 notice');
  }
  const entry = notice(parse(json, 'notice', MAX_NOTICE));
  requireThat(json === serialize(entry), 'invalid-payload', 'The notice must use its canonical encoding');
  return entry;
}

