import { randomUUID } from 'node:crypto';
import { canonical, fields, identifier, integer, refuse, sortedIds } from '../service/contracts.js';
import { chooseSlot, leasePolicy, resolvePurpose } from '../perimeter/policy.js';
import { signedJob } from '../attest/wire.js';

export function openGrant(store, registry, location, actor, payload, now) {
  fields(payload,['requestId','terminal','purpose','services','duration'],'access request');
  const demand = {
    requestId: identifier(payload.requestId,'request ID'),
    terminal: identifier(payload.terminal,'terminal'),
    purpose: identifier(payload.purpose,'purpose'),
    services: sortedIds(payload.services,64,'requested services'),
    duration: integer(payload.duration,1000,86_400_000,'duration'),
  };
  const prior = store.byRequest(location.id,actor.id,demand.requestId);
  if (prior) {
    if (canonical(JSON.parse(prior.request)) !== canonical(demand)) {
      refuse(409,'request_collision','request ID is already bound to a different request');
    }
    return { repeated:true, grant:prior.id };
  }
  resolvePurpose(registry,location,demand);
  if (store.byTerminal(location.id,demand.terminal)) {
    refuse(409,'terminal_pending','terminal already has an open request in this location');
  }
  const id = randomUUID();
  store.openRequest(id,location.id,actor.id,demand,now);
  store.audit(store.get(id),actor.id,'requested',{ purpose:demand.purpose, services:demand.services },now);
  return { repeated:false, grant:id };
}

function queue(ledger, key, location, row, phase, now) {
  const policy = JSON.parse(row.policy);
  for (const device of location.controllers.values()) {
    const command = {
      v:1,
      controller:device.id,
      plane:device.plane,
      phase,
      grant:row.id,
      generation:row.generation,
      location:location.id,
      fingerprint:row.fingerprint,
      issuedAt:now,
      validUntil:phase==='install'?row.expires_at:null,
      policy:phase==='install'?policy:null,
      address:policy.address,
    };
    ledger.saveWork(row.id,device.plane,phase,signedJob(key,command));
  }
}

export function beginRetirement(ledger, key, location, row, reason, actor, now) {
  ledger.retire(row.id,reason,now);
  queue(ledger,key,location,row,'remove',now);
  ledger.audit(row,actor,'retirement_started',{ reason, generation:row.generation },now);
}

export function drainExpired(ledger, key, location, now) {
  for (const row of ledger.expired(location.id,now)) {
    beginRetirement(ledger,key,location,row,'expired','desk-clock',now);
  }
}

export function applyAction(ledger,key,registry,location,row,actor,operation,payload,now) {
  fields(payload,['requestId'],'grant action');
  const requestId = identifier(payload.requestId,'action request ID');
  const prior = ledger.action(row.id,actor.id,requestId);
  if (prior) {
    if (prior.operation !== operation) refuse(409,'action_collision','action ID is already bound');
    return { repeated:true, ...JSON.parse(prior.result) };
  }
  if (operation==='approve') {
    if (row.state!=='requested') refuse(409,'approval_closed','request cannot be approved in its current state');
    const slot = chooseSlot(ledger,location);
    const generation = ledger.nextGeneration(location.id,slot);
    const verdict = leasePolicy(registry,location,row,slot,generation);
    const expiresAt = now + JSON.parse(row.request).duration;
    ledger.install(row.id,slot,generation,verdict.policy,verdict.fingerprint,now,expiresAt);
    queue(ledger,key,location,ledger.get(row.id),'install',now);
    ledger.audit(row,actor.id,'approved',{ fingerprint:verdict.fingerprint, slot, generation, expiresAt },now);
  } else if ((operation==='decline' && row.state!=='requested') ||
      (operation==='revoke' && row.state==='requested')) {
    refuse(409,'action_not_available','action does not apply to the current grant state');
  } else if (row.state==='requested') {
    ledger.closeGrant(row.id,operation,now);
    ledger.audit(row,actor.id,'closed_without_allocation',{ reason:operation },now);
  } else if (row.state==='installing') {
    beginRetirement(ledger,key,location,row,operation,actor.id,now);
  } else {
    refuse(409,'terminal_state','the request is already retiring or closed');
  }
  const result = { grant:row.id, state:ledger.get(row.id).state };
  ledger.saveAction(row.id,actor.id,requestId,operation,payload,result);
  return { repeated:false, ...result };
}
