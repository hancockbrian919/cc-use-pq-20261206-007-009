import { randomUUID } from 'node:crypto';
import { fields, identifier, invalid, refuse } from '../service/contracts.js';
import { addressAt, slotAt } from '../perimeter/ip.js';
import { PLANES } from '../perimeter/registry.js';
import { commandHash, decodeAlternative, decodeCustodyReceipt, decodeObservation } from '../attest/wire.js';
import { clearanceBasis, tryReleaseIfClear } from '../query/clearance-state.js';

function text(value, name, max = 240) {
  if (typeof value !== 'string' || value.trim().length === 0 || value.length > max) {
    invalid(name + ' must be a non-empty string of at most ' + max + ' characters');
  }
  return value;
}

function actionReplay(ledger, grantId, actor, requestId, operation) {
  const prior = ledger.action(grantId, actor.id, requestId);
  if (!prior) return null;
  if (prior.operation !== operation) {
    refuse(409, 'action_collision', 'action ID is already bound to a different operation');
  }
  return { ...JSON.parse(prior.result), repeated: true };
}

function remember(ledger, grantId, actor, requestId, operation, payload, result) {
  ledger.saveAction(grantId, actor.id, requestId, operation, payload, result);
}

export function outageView(row, location) {
  return {
    id: row.id, location: row.location, grant: row.grant_id, slot: row.slot, generation: row.generation,
    address: addressAt(location.subnet, row.slot), plane: row.plane, controller: row.controller_id,
    reason: row.reason, actor: row.actor, at: row.at,
  };
}

export function outageBrief(row, address = null) {
  return {
    id: row.id, location: row.location, grant: row.grant_id, slot: row.slot, generation: row.generation,
    ...(address ? { address } : {}), plane: row.plane, controller: row.controller_id,
    reason: row.reason, actor: row.actor, at: row.at,
  };
}

export function custodyView(row) {
  return {
    id: row.id, location: row.location, grant: row.grant_id, slot: row.slot, generation: row.generation,
    address: row.address, custodian: row.custodian, reason: row.reason, actor: row.actor,
    status: row.status, startedAt: row.started_at, releasedAt: row.released_at,
    receipt: row.receipt ? JSON.parse(row.receipt) : null,
  };
}

export function altView(row) {
  return {
    id: row.id, location: row.location, grant: row.grant_id, slot: row.slot, generation: row.generation,
    plane: row.plane, inspector: row.inspector, seq: row.seq, phase: row.phase, verdict: row.verdict,
    observedAt: row.observed_at, receivedAt: row.received_at, digest: row.digest,
    accepted: row.accepted_at !== null, acceptedAt: row.accepted_at, acceptedBy: row.accepted_by,
    acceptRequestId: row.accept_request_id,
  };
}

export function changeView(row) {
  return {
    id: row.id, location: row.location, grant: row.grant_id, slot: row.slot, generation: row.generation,
    plane: row.plane, kind: row.kind, detail: row.detail, requestId: row.request_id, actor: row.actor, at: row.at,
  };
}

export function lateReportView(row) {
  return {
    serial: row.serial, id: row.id, location: row.location, grant: row.grant_id, plane: row.plane,
    generation: row.generation, digest: row.digest, actor: row.actor, arrivedAt: row.arrived_at,
    adjudication: JSON.parse(row.adjudication),
  };
}

function visibleGrant(ledger, location, grantId) {
  const row = ledger.get(grantId);
  if (!row || row.location !== location.id) refuse(404, 'grant_unknown', 'grant is not visible in this scope');
  return row;
}

// 1) Record loss of contact, pinned to the exact address generation and security plane.
export function declareOutage(ledger, registry, location, actor, input, now) {
  fields(input, ['requestId', 'grant', 'plane', 'reason'], 'loss-of-contact declaration');
  const requestId = identifier(input.requestId, 'request ID');
  const grantId = identifier(input.grant, 'grant ID');
  const plane = PLANES.includes(input.plane) ? input.plane : refuse(400, 'invalid_input', 'unsupported plane');
  const reason = text(input.reason, 'loss reason', 160);
  const row = visibleGrant(ledger, location, grantId);
  const replay = actionReplay(ledger, row.id, actor, requestId, 'control_outage');
  if (replay) return replay;
  if (row.state !== 'retiring' || !row.slot) {
    refuse(409, 'phase_not_clearance', 'loss of contact is recorded for an allocation already in clearance');
  }
  const controller = location.controllers.get(plane);
  if (!controller) refuse(404, 'controller_unknown', 'the plane has no registered controller');
  if (ledger.outageForScope(row.id, plane)) {
    refuse(409, 'outage_exists', 'loss of contact is already recorded for this exact generation and plane',
      { outage: outageView(ledger.outageForScope(row.id, plane), location) });
  }
  const record = {
    id: randomUUID(), location: location.id, grant: row.id, slot: row.slot, generation: row.generation,
    plane, controller: controller.id, reason, requestId, actor: actor.id, at: now,
  };
  ledger.saveOutage(record);
  ledger.audit(row, actor.id, 'control_lost', {
    slot: row.slot, generation: row.generation, address: addressAt(location.subnet, row.slot),
    plane, controller: controller.id, reason,
  }, now);
  const result = { repeated: false, outage: outageView(ledger.outageForScope(row.id, plane), location) };
  remember(ledger, row.id, actor, requestId, 'control_outage', input, result);
  return result;
}

// 2) Hand the original access port to a qualified isolation custodian while verified
//    access isolation is still holding. Custody is a protective hold, not clearance.
export function createCustody(ledger, registry, location, actor, input, now) {
  const withReceipt = Object.hasOwn(input, 'receipt');
  fields(input, withReceipt
    ? ['requestId', 'grant', 'custodian', 'reason', 'receipt']
    : ['requestId', 'grant', 'custodian', 'reason'], 'custody request');
  const requestId = identifier(input.requestId, 'request ID');
  const grantId = identifier(input.grant, 'grant ID');
  const custodianId = identifier(input.custodian, 'custodian ID');
  const reason = text(input.reason, 'custody reason', 240);
  const row = visibleGrant(ledger, location, grantId);
  const replay = actionReplay(ledger, row.id, actor, requestId, 'custody_handover');
  if (replay) return replay;
  if (row.state !== 'retiring' || !row.slot) {
    refuse(409, 'phase_not_clearance', 'custody applies to an allocation in clearance');
  }
  const custodian = registry.principalById.get(custodianId);
  if (!custodian || custodian.role !== 'verifier' || !custodian.key ||
      !custodian.locations.includes(location.id)) {
    refuse(403, 'custodian_not_qualified',
      'custodian must be a registered independent verifier assigned to this location');
  }
  const edgeBasis = clearanceBasis(ledger, row, 'edge');
  if (edgeBasis.verdict !== 'cleared' || !edgeBasis.current) {
    refuse(409, 'custody_without_verified_isolation',
      'the access-side clearance must already be verified and current before the port is custodied',
      { edge: { verdict: edgeBasis.verdict, current: edgeBasis.current, stale: edgeBasis.stale } });
  }
  if (ledger.activeCustody(row.id)) {
    refuse(409, 'custody_exists', 'the original port is already held in custody',
      { custody: custodyView(ledger.activeCustody(row.id)) });
  }
  const address = addressAt(location.subnet, row.slot);
  let receiptPacket = null;
  if (withReceipt && input.receipt !== null && input.receipt !== undefined) {
    const decoded = decodeCustodyReceipt(custodian.key, input.receipt);
    const b = decoded.body;
    if (b.location !== location.id || b.grant !== row.id || b.slot !== row.slot ||
        b.generation !== row.generation || b.address !== address || b.custodian !== custodian.id ||
        b.action !== 'handover') {
      refuse(409, 'custody_receipt_scope', 'custody receipt does not match this exact port generation and custodian');
    }
    if (b.at < row.retired_at || b.at > now + location.skew) {
      refuse(422, 'custody_receipt_time', 'custody receipt time is outside the authorized window');
    }
    receiptPacket = input.receipt;
  }
  const record = {
    id: randomUUID(), location: location.id, grant: row.id, slot: row.slot, generation: row.generation,
    address, custodian: custodian.id, reason, requestId, actor: actor.id, at: now,
  };
  ledger.saveCustody(record, receiptPacket);
  ledger.audit(row, actor.id, 'custody_started', {
    slot: row.slot, generation: row.generation, address, custodian: custodian.id,
    receipt: receiptPacket !== null,
  }, now);
  const result = { repeated: false, custody: custodyView(ledger.activeCustody(row.id)) };
  remember(ledger, row.id, actor, requestId, 'custody_handover', input, result);
  return result;
}

// 3) Independent evidence of actual clearance for the unreachable side, anchored to the
//    exact legacy removal instruction and policy fingerprint it covers.
export function submitAlternative(ledger, registry, location, actor, input, now) {
  fields(input, ['requestId', 'packet'], 'alternative evidence submission');
  const requestId = identifier(input.requestId, 'request ID');
  if (actor.role !== 'verifier' || !actor.key) {
    refuse(403, 'verifier_scope', 'only a registered independent verifier may submit alternative evidence');
  }
  const envelope = input.packet;
  const { body, digest } = decodeAlternative(actor.key, envelope);
  if (body.location !== location.id || body.inspector !== actor.id) {
    refuse(403, 'alternative_scope', 'alternative statement does not name this location and its authenticated inspector');
  }
  const row = visibleGrant(ledger, location, body.grant);
  if (row.generation !== body.generation) {
    refuse(409, 'generation_unknown', 'alternative evidence does not match this resource generation');
  }
  const replay = actionReplay(ledger, row.id, actor, requestId, 'submit_alternative');
  if (replay) return replay;
  const controller = location.controllers.get(body.plane);
  if (!controller || body.controller !== controller.id) {
    refuse(409, 'alternative_scope', 'evidence must name the registered controller identity of the covered security side');
  }
  if (row.state !== 'retiring' || body.phase !== 'remove') {
    refuse(409, 'phase_ended', 'alternative clearance belongs to the current removal phase');
  }
  const address = addressAt(location.subnet, row.slot);
  const outage = ledger.outageForScope(row.id, body.plane);
  if (!outage || outage.generation !== row.generation || outage.slot !== row.slot) {
    refuse(409, 'outage_required',
      'alternative verification requires a recorded loss of contact for this exact generation and security side',
      { scope: { location: location.id, address, slot: row.slot, generation: row.generation, plane: body.plane } });
  }
  const command = ledger.work(row.id, body.plane, 'remove');
  if (!command) throw new Error('allocated grant does not have the required removal instruction');
  if (body.commandHash !== commandHash(command.body)) {
    refuse(409, 'command_mismatch',
      'alternative evidence must identify the exact signed removal instruction it covers');
  }
  if (body.fingerprint !== row.fingerprint || body.fingerprint !== command.body.fingerprint) {
    refuse(409, 'coverage_mismatch',
      'evidence fingerprint does not match the legacy policy configuration left by this generation');
  }
  if (body.address !== address || command.body.address !== address) {
    refuse(409, 'coverage_mismatch', 'evidence address does not match the legacy slot generation');
  }
  const sameSeq = ledger.altBySeq(row.id, body.plane, actor.id, body.seq);
  if (sameSeq) {
    if (sameSeq.digest === digest) return { repeated: true, evidence: altView(sameSeq) };
    refuse(409, 'evidence_stale', 'sequence is already bound to a different statement');
  }
  const mine = ledger.latestAltByInspector(row.id, body.plane, actor.id);
  if (mine && (mine.seq >= body.seq || mine.observed_at > body.at)) {
    refuse(409, 'evidence_stale', 'sequence and observation time cannot overwrite more recent evidence');
  }
  if (body.at < command.body.issuedAt || body.at > now + location.skew) {
    refuse(422, 'evidence_time', 'observation time is outside the authorized window');
  }
  if (body.verdict === 'cleared' && body.at > now) {
    refuse(422, 'evidence_time', 'a future observation cannot certify that the slot is already clean');
  }
  const record = {
    id: randomUUID(), location: location.id, grant: row.id, slot: row.slot, generation: row.generation,
    plane: body.plane, inspector: actor.id, seq: body.seq, phase: body.phase, verdict: body.verdict,
    at: body.at, receivedAt: now, digest,
  };
  const saved = ledger.saveAltEvidence(record, envelope);
  ledger.audit(row, actor.id, 'alternative_observed', {
    plane: body.plane, seq: body.seq, verdict: body.verdict, digest, method: body.method,
    coverage: { phase: body.phase, commandHash: body.commandHash, fingerprint: body.fingerprint, address },
  }, now);
  const result = { repeated: false, evidence: altView(saved) };
  remember(ledger, row.id, actor, requestId, 'submit_alternative', input, result);
  return result;
}

// 4) The authorized post (approver) accepts the independent evidence into the clearance
//    record. Acceptance of a cleared statement can release the allocation only when the
//    other side's residual evidence is also current.
export function acceptAlternative(ledger, registry, location, actor, row, input, now) {
  fields(input, ['requestId', 'evidenceId'], 'alternative evidence acceptance');
  const requestId = identifier(input.requestId, 'request ID');
  const evidenceId = identifier(input.evidenceId, 'evidence ID');
  const replay = actionReplay(ledger, row.id, actor, requestId, 'accept_alternative');
  if (replay) return replay;
  const ev = ledger.altById(evidenceId);
  if (!ev || ev.location !== location.id || ev.grant_id !== row.id) {
    refuse(404, 'alt_unknown', 'alternative evidence is not visible in this scope');
  }
  if (ev.accepted_at !== null) {
    refuse(409, 'evidence_already_accepted', 'this alternative evidence has already been accepted',
      { acceptedBy: ev.accepted_by, acceptedAt: ev.accepted_at });
  }
  ledger.markAltAccepted(ev.serial, actor.id, requestId, now);
  ledger.audit(row, actor.id, 'alternative_accepted', {
    evidenceId: ev.id, plane: ev.plane, inspector: ev.inspector, verdict: ev.verdict,
    sequence: ev.seq, digest: ev.digest,
  }, now);
  const fresh = ledger.get(row.id);
  const released = tryReleaseIfClear(ledger, fresh, now, actor.id);
  const result = {
    repeated: false, grant: row.id, evidence: altView(ledger.altById(ev.id)),
    state: ledger.get(row.id).state, released,
  };
  remember(ledger, row.id, actor, requestId, 'accept_alternative', input, result);
  return result;
}

// 5) Register that an alternative/custody measure changed configuration on a security
//    side the surviving clearance evidence depended on. Later currency checks then treat
//    the older evidence as no longer representative until a fresh inspection arrives.
export function registerConfigChange(ledger, registry, location, actor, row, input, now) {
  fields(input, ['requestId', 'plane', 'kind', 'detail'], 'configuration change');
  const requestId = identifier(input.requestId, 'request ID');
  const plane = ['edge', 'border', 'both'].includes(input.plane)
    ? input.plane : refuse(400, 'invalid_input', 'unsupported configuration plane');
  const kind = ['custody-fence', 'alternative-remediation', 'port-reconfiguration', 'manual-change']
    .includes(input.kind) ? input.kind : refuse(400, 'invalid_input', 'unsupported configuration change kind');
  const detail = text(input.detail, 'change detail', 240);
  const replay = actionReplay(ledger, row.id, actor, requestId, 'config_change');
  if (replay) return replay;
  if (!row.slot) refuse(409, 'allocation_missing', 'configuration change requires an allocated generation');
  const record = {
    id: randomUUID(), location: location.id, grant: row.id, slot: row.slot, generation: row.generation,
    plane, kind, detail, requestId, actor: actor.id, at: now,
  };
  ledger.saveConfigChange(record);
  ledger.audit(row, actor.id, 'configuration_changed', {
    slot: row.slot, generation: row.generation, plane, kind, detail,
  }, now);
  const result = { repeated: false, change: changeView(ledger.configChangeById(record.id)) };
  remember(ledger, row.id, actor, requestId, 'config_change', input, result);
  return result;
}

// 6) Adjudicate a late signed report from a controller that reconnects after the fact.
//    The report is cryptographically verified and matched to its exact legacy instruction;
//    the answer states whether it can still serve the current/new generation release.
export function adjudicateLateReport(ledger, registry, location, actor, input, now) {
  fields(input, ['requestId', 'packet'], 'late report adjudication');
  const requestId = identifier(input.requestId, 'request ID');
  const packet = input.packet;
  if (!packet || typeof packet !== 'object' || Array.isArray(packet)) {
    refuse(400, 'invalid_input', 'signed observation envelope is required');
  }
  fields(packet, ['body', 'signature'], 'signed observation');
  const plane = PLANES.includes(packet.body?.plane)
    ? packet.body.plane : refuse(400, 'invalid_input', 'unsupported plane in late report');
  const controller = location.controllers.get(plane);
  if (!controller) refuse(404, 'controller_unknown', 'the plane has no registered controller');
  const { body, digest } = decodeObservation(controller.key, packet);
  if (body.location !== location.id || body.controller !== controller.id) {
    refuse(403, 'observation_scope', 'report does not name the registered controller and its location');
  }
  const row = visibleGrant(ledger, location, body.grant);
  const replay = actionReplay(ledger, row.id, actor, requestId, 'late_report');
  if (replay) return replay;
  const byDigest = ledger.lateByDigest(digest);
  if (byDigest) return { repeated: true, lateReport: lateReportView(byDigest) };

  const command = ledger.work(row.id, plane, body.phase);
  const commandMatches = Boolean(command && body.commandHash === commandHash(command.body));
  const address = command?.body?.address ?? (row.policy ? JSON.parse(row.policy).address : null);
  const slot = address ? slotAt(location.subnet, address) : row.slot;
  const occupant = slot ? ledger.occupantAtSlot(location.id, slot) : null;
  const phaseCurrent = (row.state === 'installing' && body.phase === 'install') ||
    (row.state === 'retiring' && body.phase === 'remove');
  const latest = ledger.latest(row.id, plane);
  const sequenceFresh = !latest || latest.seq < body.seq ||
    (latest.seq === body.seq && latest.digest === digest);
  const timeWindowOk = Boolean(command &&
    body.at >= command.body.issuedAt && body.at <= now + location.skew &&
    !(body.phase === 'remove' && body.at > now));
  const canIngestNow = Boolean(phaseCurrent && commandMatches && sequenceFresh && timeWindowOk);

  const reasons = [];
  if (!commandMatches) reasons.push('command_hash_mismatch');
  if (row.state === 'closed') reasons.push('named_grant_closed');
  if (!phaseCurrent) reasons.push('phase_not_current');
  if (!sequenceFresh) reasons.push('sequence_not_newer_evidence');
  if (!timeWindowOk) reasons.push('observation_time_out_of_window');
  if (occupant && occupant.id !== row.id) reasons.push('address_generation_superseded');

  const adjudication = {
    report: {
      grant: body.grant, location: body.location, plane, controller: body.controller,
      generation: body.generation, phase: body.phase, verdict: body.verdict, seq: body.seq,
      at: body.at, digest, commandHashMatches: commandMatches,
    },
    namedGrant: {
      grant: row.id, state: row.state, generation: row.generation,
      retirement: row.retirement, closedAt: row.closed_at,
    },
    slot: slot ? { slot, address } : null,
    currentOccupant: occupant ? {
      grant: occupant.id, generation: occupant.generation, state: occupant.state, address,
    } : null,
    route: canIngestNow ? 'observation_intake' : 'historical_record',
    reasons,
    participatesInCurrentGeneration: canIngestNow && Boolean(occupant && occupant.id === row.id),
    participatesInNewGenerationRelease: false,
    conclusion: canIngestNow
      ? 'The report still belongs to the open phase of its own generation and may be accepted through /observations; it cannot certify any later address generation.'
      : 'The reconnecting controller delivered a genuine report about an earlier address generation and phase. Scope, generation and phase fences keep it out of the new generation release; it is retained as historical evidence.',
  };
  const record = {
    id: randomUUID(), location: location.id, grant: row.id, plane,
    generation: body.generation, digest, actor: actor.id, at: now,
  };
  ledger.saveLateReport(record, packet, adjudication);
  ledger.audit(row, actor.id, 'late_report_adjudicated', {
    plane, generation: body.generation, verdict: body.verdict, digest,
    route: adjudication.route, reasons,
  }, now);
  const result = { repeated: false, lateReport: lateReportView(ledger.lateByDigest(digest)) };
  remember(ledger, row.id, actor, requestId, 'late_report', input, result);
  return result;
}

export function listOutages(ledger, location, after, limit) {
  const rows = ledger.outagePage(location.id, after, limit + 1);
  const page = rows.slice(0, limit);
  return { outages: page.map((row) => outageView(row, location)),
    nextCursor: rows.length > limit ? page.at(-1).serial : null };
}

export function listCustodies(ledger, location, after, limit) {
  const rows = ledger.custodyPage(location.id, after, limit + 1);
  const page = rows.slice(0, limit);
  return { custodies: page.map(custodyView),
    nextCursor: rows.length > limit ? page.at(-1).serial : null };
}

export function alternativeTrail(ledger, row, after, limit) {
  const rows = ledger.altTrail(row.id, after, limit + 1);
  const page = rows.slice(0, limit);
  return { grant: row.id, records: page.map(altView),
    nextCursor: rows.length > limit ? page.at(-1).serial : null };
}

export function listLateReports(ledger, location, after, limit) {
  const rows = ledger.lateReportPage(location.id, after, limit + 1);
  const page = rows.slice(0, limit);
  return { reports: page.map(lateReportView),
    nextCursor: rows.length > limit ? page.at(-1).serial : null };
}
