import { canonical, edPublic, enumValue, fields, hash, hex, identifier, indexed, integer,
  invalid, list, refuse, sortedIds } from '../service/contracts.js';
import { includes, ipv4, network, privateRange } from './ip.js';

export const PLANES = ['edge', 'border'];
const roles = ['dispatcher', 'approver', 'auditor', 'participant', 'verifier'];

function service(source) {
  fields(source, ['id', 'address', 'port'], 'service');
  const ip = ipv4(source.address);
  privateRange(ip, ip);
  return { id: identifier(source.id, 'service ID'), address: source.address,
    port: integer(source.port, 1, 65535, 'service port') };
}

function location(source, services) {
  fields(source, ['id', 'cidr', 'spareSlots', 'purposes', 'controllers'], 'network location');
  const id = identifier(source.id, 'location ID');
  const subnet = network(source.cidr);
  const spareSlots = list(source.spareSlots, 0, subnet.hosts - 1, 'reserved slots').map((slot) => integer(slot, 1, subnet.hosts, 'reserved slot'));
  indexed(list(spareSlots, 0, subnet.hosts - 1, 'reserved slots'), (slot) => slot, 'reserved slot');
  fields(source.controllers, PLANES, 'controllers');
  const controllers = new Map();
  for (const plane of PLANES) {
    const record = source.controllers[plane];
    fields(record, ['id', 'key', 'tokenHash'], 'controller');
    controllers.set(plane, {
      id: identifier(record.id, 'controller ID'), plane, location: id,
      tokenHash: hex(record.tokenHash, 'controller credential'), keyString: record.key, key: edPublic(record.key),
    });
  }
  const purposes = indexed(list(source.purposes, 1, 32, 'purposes').map((purpose) => {
    fields(purpose, ['id', 'services', 'maxDuration'], 'purpose');
    const names = sortedIds(purpose.services, 64, 'allowed services');
    if (names.some((name) => !services.has(name))) invalid('purpose references an unknown service');
    return {
      id: identifier(purpose.id, 'purpose ID'),
      services: names,
      maxDuration: integer(purpose.maxDuration, 1000, 86_400_000, 'maximum duration'),
    };
  }), ({ id }) => id, 'purpose');
  return { id, subnet, spareSlots: spareSlots.sort((a,b) => a-b), purposes, controllers };
}

function principal(value, locations) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) invalid('principal must be an object');
  for (const key of ['id', 'role', 'locations', 'tokenHash']) {
    if (!Object.hasOwn(value, key)) invalid('principal requires field: ' + key);
  }
  if (Object.keys(value).some((key) => !['id', 'role', 'locations', 'tokenHash', 'key'].includes(key))) {
    invalid('principal has unsupported fields');
  }
  const id = identifier(value.id, 'principal ID');
  const role = enumValue(value.role, roles, 'role');
  const locationIds = sortedIds(value.locations, 64, 'locations');
  if (locationIds.some((id) => !locations.has(id))) invalid('principal location is unknown');
  const tokenHash = hex(value.tokenHash, 'credential digest');
  let keyString = null;
  let key = null;
  if (Object.hasOwn(value, 'key') && value.key !== undefined && value.key !== null) {
    keyString = value.key;
    key = edPublic(keyString);
    if (role !== 'verifier') invalid('only an independent verifier principal may carry a signing key');
  } else if (role === 'verifier') {
    invalid('verifier principal must carry an independent Ed25519 signing key');
  }
  return { id, role, locations: locationIds, tokenHash, keyString, key };
}

function byId(values) {
  return [...values].sort((a,b) => a.id === b.id ? 0 : a.id < b.id ? -1 : 1);
}

export function readRegistry(config) {
  fields(config, ['version', 'issuer', 'locations', 'services', 'principals', 'clockSkewMs'], 'registry');
  integer(config.version, 1, 1, 'registry version');
  const skew = integer(config.clockSkewMs, 0, 60_000, 'clock skew');
  const issuer = edPublic(config.issuer);
  const services = indexed(list(config.services, 1, 64, 'services').map(service), (item) => item.id, 'service');
  indexed(services.values(), ({ address, port }) => address + ':' + port, 'service endpoint');
  const locations = indexed(list(config.locations, 1, 64, 'locations').map((item) => location(item, services)),
    (item) => item.id, 'location');
  const subnets = [...locations.values()].map(({ subnet }) => subnet).sort((a,b) => a.first-b.first);
  if (subnets.some((item,i) => i > 0 && subnets[i-1].last >= item.first)) invalid('overlapping access networks');
  for (const item of services.values()) {
    if (subnets.some((subnet) => includes(subnet, item.address))) invalid('a service is inside an attendee address pool');
  }
  const principals = list(config.principals, 4, 1024, 'principals').map((value) => principal(value, locations));
  const devices = [...locations.values()].flatMap((value) => [...value.controllers.values()]);
  indexed([...devices, ...principals], ({ id }) => id, 'actor ID');
  indexed([config.issuer, ...devices.map(({ keyString }) => keyString),
    ...principals.filter(({ keyString }) => keyString).map(({ keyString }) => keyString)],
  (value) => value, 'signing key');
  const auth = indexed([...devices, ...principals], ({ tokenHash }) => tokenHash, 'bearer credential');
  const requiredRoles = ['dispatcher', 'approver', 'auditor', 'participant'];
  for (const { id } of locations.values()) {
    if (requiredRoles.some((role) => !principals.some((item) => item.role === role && item.locations.includes(id)))) {
      invalid('location is missing a required operator or participant role: ' + id);
    }
  }
  const manifest = {
    issuer: config.issuer, skew, services: byId(services.values()),
    principals: byId(principals).map(({ id, role, locations: assigned, tokenHash, keyString }) => ({
      id, role, locations: assigned, tokenHash, ...(keyString ? { key: keyString } : {}),
    })),
    locations: byId(locations.values()).map(({ id, subnet, spareSlots, purposes, controllers }) => ({
      id, subnet, spareSlots, purposes: byId(purposes.values()),
      controllers: [...controllers.values()].map(({ id, plane, tokenHash, keyString }) => ({ id, plane, tokenHash, keyString })),
    })),
  };
  return {
    locations, services, auth, issuer, skew,
    principalById: indexed(principals, (item) => item.id, 'principal'),
    fingerprint: hash(canonical(manifest)),
  };
}

export function authenticate(registry, header) {
  const match = typeof header === 'string' && /^Bearer ([A-Za-z0-9_-]{32,128})$/i.exec(header);
  const actor = match && registry.auth.get(hash(match[1]));
  if (!actor) refuse(401, 'authentication_required', 'valid bearer credentials are required');
  return actor;
}

export function requireRole(actor, roles, location) {
  if (!roles.includes(actor.role) || !actor.locations.includes(location)) {
    refuse(403, 'actor_scope', 'actor is not authorized for this action and location');
  }
}

export function locationOf(registry, id) {
  const location = registry.locations.get(id);
  if (!location) refuse(404, 'location_unknown', 'location is not registered');
  return location;
}
