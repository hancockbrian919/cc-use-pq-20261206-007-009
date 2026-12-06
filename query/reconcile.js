import { PLANES } from '../perimeter/registry.js';
import { addressAt } from '../perimeter/ip.js';
import { refuse } from '../service/contracts.js';
import { clearanceBasis } from './clearance-state.js';
import { altView, custodyView, outageView } from '../admission/alternative.js';

function planeProgress(ledger, row, plane, now) {
  const latest=ledger.latest(row.id,plane);
  if (row.state==='installing') {
    if (!latest || latest.phase!=='install') return { plane, next:'verify_installation' };
    if (latest.observed_at>now && latest.verdict==='verified') {
      return { plane, next:'wait_for_observed_time', sequence:latest.seq };
    }
    if (latest.verdict==='deviation') return { plane, next:'correct_deviation', sequence:latest.seq };
    return { plane, next:'none', sequence:latest.seq };
  }
  // Clearance phase: merge the registered controller lane with accepted alternative
  // evidence and apply configuration-change currency invalidation.
  const basis = clearanceBasis(ledger, row, plane);
  if (!basis.lane) return { plane, next:'verify_removal' };
  if (basis.verdict==='residual') {
    return { plane, next:'clear_residual', sequence:basis.sequence, basis:basis.lane };
  }
  if (!basis.current) {
    return { plane, next:'reverify_configuration', sequence:basis.sequence, basis:basis.lane,
      stale:true, staleReason:'configuration_changed_after_evidence', changeAt:basis.changeAt,
      changeKind:basis.changeKind };
  }
  return { plane, next:'none', sequence:basis.sequence, basis:basis.lane,
    ...(basis.inspector ? { inspector:basis.inspector } : {}) };
}

export function poolReport(ledger, location, now) {
  const occupants=ledger.slotOccupants(location.id);
  const allocations=occupants.map((row) => {
    const address=JSON.parse(row.policy).address;
    const outages=ledger.outagesForGrant(row.id).map((item) => outageView(item,location));
    const custodyRow=ledger.activeCustody(row.id);
    const alternative=PLANES.map((plane) => {
      const item=ledger.latestAlt(row.id,plane);
      return item ? altView(item) : { plane, status:'none' };
    });
    return {
      grant:row.id, slot:row.slot, generation:row.generation, state:row.state,
      address, expiresAt:row.expires_at, retirement:row.retirement,
      outages,
      custody:custodyRow ? custodyView(custodyRow) : null,
      alternative,
      controllers:PLANES.map((plane)=>planeProgress(ledger,row,plane,now)),
    };
  });
  const totals=allocations.reduce((counts,{ state }) => {
    counts[state]++;
    return counts;
  },{ installing:0,retiring:0 });
  const capacity=location.subnet.hosts-location.spareSlots.length;
  return {
    location:location.id, asOf:now, capacity, reserved:location.spareSlots.length,
    available:capacity-occupants.length, ...totals, pending:ledger.pendingCount(location.id), allocations,
  };
}

export function packetTrail(ledger, row, plane) {
  if (!row.slot) refuse(404,'allocation_missing','request has not received an address');
  return {
    grant:row.id, plane, generation:row.generation,
    install:ledger.work(row.id,plane,'install'), remove:ledger.work(row.id,plane,'remove'),
  };
}

export function observationTrail(ledger, row, plane, after, size) {
  if (!row.slot) refuse(404,'allocation_missing','request has not received an address');
  const records=ledger.readObservations(row.id,plane,after,size+1);
  const page=records.slice(0,size);
  return {
    grant:row.id,plane,generation:row.generation,
    records:page.map(({ received_at, digest, packet }) => ({
      receivedAt:received_at, digest, signed:JSON.parse(packet),
    })),
    nextCursor:records.length>size?page.at(-1).seq:null,
  };
}

export function workPage(ledger, location, plane, after, limit) {
  const rows=ledger.controllerJobs(location.id,plane,after,limit+1);
  const page=rows.slice(0,limit);
  return {
    location:location.id,
    plane,
    jobs:page.map(({ packet })=>JSON.parse(packet)),
    nextCursor:rows.length>limit?page.at(-1).slot:null,
  };
}

export function grantWork(ledger, location, plane, grant) {
  const row=ledger.get(grant);
  if (!row || row.location!==location.id || !row.slot) {
    refuse(404,'work_unavailable','grant has no work for this controller');
  }
  const phase=row.state==='installing'?'install':row.state==='retiring'?'remove':null;
  if (!phase) refuse(409,'work_closed','the allocation is no longer under a controller operation');
  const packet=ledger.work(row.id,plane,phase);
  if (!packet) throw new Error('allocated grant does not have required controller work');
  return { location:location.id, plane, phase, command:packet };
}
