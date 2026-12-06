import { PLANES } from '../perimeter/registry.js';

// A plane's current clearance basis merges two independent lanes:
//   1. the registered controller's signed remove observation (original lane),
//   2. an accepted alternative verification from an independently qualified verifier.
// A configuration change registered AFTER the evidence was observed invalidates that
// evidence as a statement about the current configuration; a later inspection restores
// currency. Evidence is never deleted: the audit and signature trails stay intact.

function controllerCandidate(item) {
  if (!item || item.phase !== 'remove') return null;
  return {
    lane: 'controller',
    verdict: item.verdict,
    sequence: item.seq,
    observedAt: item.observed_at,
    receivedAt: item.received_at,
    digest: item.digest,
    packet: JSON.parse(item.packet),
    inspector: null,
    evidenceId: null,
  };
}

function alternativeCandidate(item) {
  if (!item) return null;
  return {
    lane: 'alternative',
    evidenceId: item.id,
    inspector: item.inspector,
    verdict: item.verdict,
    sequence: item.seq,
    observedAt: item.observed_at,
    receivedAt: item.received_at,
    digest: item.digest,
    packet: JSON.parse(item.packet),
    acceptedAt: item.accepted_at,
    acceptedBy: item.accepted_by,
  };
}

export function clearanceBasis(ledger, row, plane) {
  const candidates = [
    controllerCandidate(ledger.latest(row.id, plane)),
    alternativeCandidate(ledger.latestAcceptedAlt(row.id, plane)),
  ].filter(Boolean);
  if (candidates.length === 0) {
    return { plane, lane: null, verdict: 'missing', sequence: null, current: false, stale: false };
  }
  candidates.sort((a, b) => (b.observedAt - a.observedAt) || (b.receivedAt - a.receivedAt));
  const basis = candidates[0];
  const change = ledger.latestConfigChange(row.id, plane);
  const stale = Boolean(change && basis.observedAt < change.at);
  return {
    plane,
    ...basis,
    current: !stale,
    stale,
    changeAt: change ? change.at : null,
    changeKind: change ? change.kind : null,
  };
}

export function clearanceView(ledger, row) {
  return {
    grant: row.id,
    slot: row.slot,
    generation: row.generation,
    planes: PLANES.map((plane) => clearanceBasis(ledger, row, plane)),
  };
}

export function bothSidesCurrentCleared(ledger, row) {
  return PLANES.every((plane) => {
    const basis = clearanceBasis(ledger, row, plane);
    return basis.verdict === 'cleared' && basis.current;
  });
}

// Closes a retiring allocation exactly when both security sides hold a current cleared
// residual-state statement. Custody or a single alternative report never closes it alone.
export function tryReleaseIfClear(ledger, row, now, actor = 'desk') {
  if (row.state !== 'retiring') return false;
  if (!bothSidesCurrentCleared(ledger, row)) return false;
  const planes = PLANES.map((plane) => {
    const basis = clearanceBasis(ledger, row, plane);
    return { plane, lane: basis.lane, sequence: basis.sequence, digest: basis.digest,
      ...(basis.inspector ? { inspector: basis.inspector } : {}) };
  });
  ledger.closeGrant(row.id, 'cleared', now);
  ledger.audit(row, actor, 'allocation_released', {
    slot: row.slot, generation: row.generation, check: 'both_sides_residual_evidence', planes,
  }, now);
  return true;
}
