import { canonical, hash, refuse } from '../service/contracts.js';
import { addressAt } from './ip.js';

export function resolvePurpose(registry, location, requested) {
  const purpose = location.purposes.get(requested.purpose);
  if (!purpose) refuse(422, 'purpose_denied', 'purpose is not available in this location');
  if (requested.duration > purpose.maxDuration) refuse(422, 'duration_denied', 'requested duration exceeds policy');
  const invalidServices = requested.services.filter((name) => !purpose.services.includes(name));
  if (invalidServices.length) refuse(422, 'services_denied', 'some services are outside the approved purpose', { services: invalidServices });
  return requested.services.map((name) => registry.services.get(name));
}

export function leasePolicy(registry, location, request, slot, generation) {
  const { id, terminal, applicant } = request;
  const requested = JSON.parse(request.request);
  const services = resolvePurpose(registry, location, requested);
  const policy = {
    grant: id,
    location: location.id,
    subject: applicant,
    terminal,
    generation,
    address: addressAt(location.subnet, slot),
    network: location.subnet.cidr,
    purpose: requested.purpose,
    services,
    defaultDecision: 'deny',
  };
  return { policy, fingerprint: hash(canonical(policy)) };
}

export function chooseSlot(ledger, location) {
  const unavailable = new Set([...location.spareSlots, ...ledger.occupied(location.id)]);
  for (let slot = 1; slot <= location.subnet.hosts; slot++) {
    if (!unavailable.has(slot)) return slot;
  }
  refuse(409, 'pool_full', 'no proven clean access address is available');
}

export function matchEndpoint(policy, endpoint) {
  return policy.services.find(({ address, port }) => address === endpoint.address && port === endpoint.port);
}
