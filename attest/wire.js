import { sign, verify } from 'node:crypto';
import { canonical, enumValue, fields, fixedBytes, hash, hex, identifier, integer, refuse } from '../service/contracts.js';
import { PLANES } from '../perimeter/registry.js';

const observationDomain = 'venue-access:observation:v1';
const jobDomain = 'venue-access:job:v1';
const snapshotDomain = 'venue-access:decision:v1';

function bytes(domain, body) {
  return Buffer.from(domain + '\n' + canonical(body), 'utf8');
}

function signBody(domain, key, body) {
  return { body, signature: sign(null,bytes(domain,body),key).toString('base64url') };
}

function authenticate(domain, key, body, value) {
  const signature = fixedBytes(value,64,'Ed25519 signature');
  const signed = bytes(domain,body);
  if (!verify(null,signed,key,signature)) refuse(401,'signature_invalid','signature does not authenticate this statement');
  return hash(signed);
}

function normalizeObservation(input) {
  fields(input,['v','grant','location','controller','plane','generation','phase','commandHash','seq','at','verdict'],'observation');
  const phase = enumValue(input.phase,['install','remove'],'observation phase');
  return {
    v: integer(input.v,1,1,'version'),
    grant: identifier(input.grant,'grant'),
    location: identifier(input.location,'location'),
    controller: identifier(input.controller,'controller'),
    plane: enumValue(input.plane,PLANES,'plane'),
    generation: integer(input.generation,1,Number.MAX_SAFE_INTEGER,'generation'),
    phase,
    commandHash: hex(input.commandHash,'command hash'),
    seq: integer(input.seq,1,Number.MAX_SAFE_INTEGER,'sequence'),
    at: integer(input.at,0,Number.MAX_SAFE_INTEGER,'observation time'),
    verdict: enumValue(input.verdict,phase==='install'?['verified','deviation']:['cleared','residual'],'observation verdict'),
  };
}

export function signObservation(key, body) {
  return signBody(observationDomain,key,normalizeObservation(body));
}

export function decodeObservation(key, packet) {
  fields(packet,['body','signature'],'signed observation');
  const body = normalizeObservation(packet.body);
  return { body, digest: authenticate(observationDomain,key,body,packet.signature) };
}

export function commandHash(body) {
  return hash(bytes(jobDomain,body));
}

export function signedJob(key, fields) {
  return signBody(jobDomain,key,fields);
}

export function checkJob(key, envelope) {
  fields(envelope,['body','signature'],'signed command');
  return authenticate(jobDomain,key,envelope.body,envelope.signature);
}

export function signDecision(key, body) {
  return signBody(snapshotDomain,key,body);
}

export function checkDecision(key, packet) {
  fields(packet,['body','signature'],'decision snapshot');
  return authenticate(snapshotDomain,key,packet.body,packet.signature);
}
