import { sign, verify } from 'node:crypto';
import { canonical, enumValue, fields, fixedBytes, hash, hex, identifier, integer, refuse } from '../service/contracts.js';
import { ipv4 } from '../perimeter/ip.js';
import { PLANES } from '../perimeter/registry.js';

const observationDomain = 'venue-access:observation:v1';
const jobDomain = 'venue-access:job:v1';
const snapshotDomain = 'venue-access:decision:v1';
const alternativeDomain = 'venue-access:alternative-clearance:v1';
const custodyDomain = 'venue-access:custody-receipt:v1';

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

const MAX_TS = Number.MAX_SAFE_INTEGER;

function dutyText(value, name, max = 240) {
  if (typeof value !== 'string' || value.trim().length === 0 || value.length > max) {
    refuse(400,'invalid_input', name + ' must be a non-empty string of at most ' + max + ' characters');
  }
  if (!/^[\p{L}\p{N} _\-.:/，。、；：（）()]+$/u.test(value)) {
    refuse(400,'invalid_input', name + ' contains unsupported characters');
  }
  return value;
}

// Independent alternative clearance evidence from a separately qualified verifier.
// Every statement anchors the exact legacy removal instruction (commandHash) and the
// exact legacy policy configuration (fingerprint) it covers for one address generation/plane.
function normalizeAlternative(input) {
  fields(input,['v','location','grant','generation','plane','controller','inspector','phase',
    'commandHash','fingerprint','address','seq','at','verdict','method','detail'],'alternative clearance statement');
  const phase = enumValue(input.phase,['remove','install'],'alternative phase');
  ipv4(input.address);
  return {
    v: integer(input.v,1,1,'version'),
    location: identifier(input.location,'location'),
    grant: identifier(input.grant,'grant'),
    generation: integer(input.generation,1,MAX_TS,'generation'),
    plane: enumValue(input.plane,PLANES,'plane'),
    controller: identifier(input.controller,'controller'),
    inspector: identifier(input.inspector,'independent inspector'),
    phase,
    commandHash: hex(input.commandHash,'command hash'),
    fingerprint: hex(input.fingerprint,'legacy policy fingerprint'),
    address: input.address,
    seq: integer(input.seq,1,MAX_TS,'sequence'),
    at: integer(input.at,0,MAX_TS,'observation time'),
    verdict: enumValue(input.verdict, phase==='install'?['verified','deviation']:['cleared','residual'],
      'alternative verdict'),
    method: dutyText(input.method,'inspection method',80),
    detail: dutyText(input.detail,'coverage detail',240),
  };
}

export function signAlternative(key, body) {
  return signBody(alternativeDomain, key, normalizeAlternative(body));
}

export function decodeAlternative(key, packet) {
  fields(packet,['body','signature'],'signed alternative statement');
  const body = normalizeAlternative(packet.body);
  return { body, digest: authenticate(alternativeDomain, key, body, packet.signature) };
}

// Signed handover receipt for custodianship of the original access port.
function normalizeCustody(input) {
  fields(input,['v','location','grant','slot','generation','address','custodian','at','action','note'],
    'custody receipt');
  ipv4(input.address);
  return {
    v: integer(input.v,1,1,'version'),
    location: identifier(input.location,'location'),
    grant: identifier(input.grant,'grant'),
    slot: integer(input.slot,1,254,'slot'),
    generation: integer(input.generation,1,MAX_TS,'generation'),
    address: input.address,
    custodian: identifier(input.custodian,'custodian'),
    at: integer(input.at,0,MAX_TS,'handover time'),
    action: enumValue(input.action,['handover'],'custody action'),
    note: dutyText(input.note,'custody note',240),
  };
}

export function signCustodyReceipt(key, body) {
  return signBody(custodyDomain, key, normalizeCustody(body));
}

export function decodeCustodyReceipt(key, packet) {
  fields(packet,['body','signature'],'signed custody receipt');
  const body = normalizeCustody(packet.body);
  return { body, digest: authenticate(custodyDomain, key, body, packet.signature) };
}
