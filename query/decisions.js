import { fields, integer, refuse } from '../service/contracts.js';
import { ipv4, privateRange } from '../perimeter/ip.js';
import { matchEndpoint } from '../perimeter/policy.js';
import { PLANES } from '../perimeter/registry.js';
import { signDecision } from '../attest/wire.js';
import { clearanceView } from './clearance-state.js';
import { custodyView, outageBrief } from '../admission/alternative.js';

function currentEvidence(ledger, row, plane) {
  const latest = ledger.latest(row.id,plane);
  return latest ? {
    plane, phase:latest.phase, sequence:latest.seq, verdict:latest.verdict,
    observedAt:latest.observed_at, receivedAt:latest.received_at, digest:latest.digest,
  } : { plane, verdict:'missing' };
}

export function readiness(ledger, row, now) {
  const evidence = PLANES.map((plane) => currentEvidence(ledger,row,plane));
  if (row.state==='requested') return { eligible:false, reason:'waiting_for_approval', evidence };
  if (row.state==='retiring' || row.state==='closed' || now>=row.expires_at) {
    return { eligible:false, reason:row.retirement==='expired' || row.state==='installing'?'expired':'inactive', evidence };
  }
  if (evidence.some(({ verdict }) => verdict==='deviation')) {
    return { eligible:false, reason:'isolation_deviation', evidence };
  }
  if (!evidence.every(({ verdict, observedAt }) => verdict==='verified' && observedAt<=now)) {
    return { eligible:false, reason:'verification_pending', evidence };
  }
  return { eligible:true, reason:'verified', evidence };
}

export function readEndpoint(value) {
  fields(value,['address','port'],'TCP destination');
  const address = ipv4(value.address);
  privateRange(address,address);
  return { address:value.address, port:integer(value.port,1,65535,'destination port') };
}

export function connectDecision(ledger, row, target, now) {
  const rule = readiness(ledger,row,now);
  const policy = row.policy ? JSON.parse(row.policy) : null;
  const matched = policy && matchEndpoint(policy,target);
  const allowed = rule.eligible && Boolean(matched);
  return {
    grant:row.id,
    location:row.location,
    terminal:row.terminal,
    generation:row.generation,
    source:policy?.address ?? null,
    target,
    assessedAt:now,
    expiresAt:row.expires_at,
    decision:allowed?'allow':'deny',
    reason:!rule.eligible?rule.reason:matched?'authorized_service':'destination_denied',
    evidence:rule.evidence,
  };
}

export function inspectGrant(ledger, row, now) {
  const custodyRow = row.slot ? ledger.activeCustody(row.id) : null;
  const address = row.policy ? JSON.parse(row.policy).address : null;
  return {
    grant:row.id, location:row.location, subject:row.applicant, terminal:row.terminal,
    request:JSON.parse(row.request), state:row.state, generation:row.generation,
    requestedAt:row.requested_at, approvedAt:row.approved_at, expiresAt:row.expires_at,
    retirement:row.retirement, retiredAt:row.retired_at, closedAt:row.closed_at,
    policy:row.policy?JSON.parse(row.policy):null, fingerprint:row.fingerprint,
    ...readiness(ledger,row,now),
    clearance: row.slot ? clearanceView(ledger,row) : null,
    outages: row.slot ? ledger.outagesForGrant(row.id).map((item) => outageBrief(item, address)) : [],
    custody: custodyRow ? custodyView(custodyRow) : null,
  };
}

export function certify(ledger, issuer, row, target, now) {
  const result = connectDecision(ledger,row,target,now);
  if (result.decision!=='allow') refuse(409,'decision_not_allow','only a currently active admitted path can be certified');
  const proofs = result.evidence.map(({ plane, sequence }) => ({
    command:ledger.work(row.id,plane,'install'),
    receipt:JSON.parse(ledger.observation(row.id,plane,sequence).packet),
  }));
  return signDecision(issuer,{ version:1, result, proofs });
}

export function listGrants(ledger, location, cursor, limit, now, who = null) {
  const rows = ledger.grantPage(location,cursor,limit+1,who);
  const page = rows.slice(0,limit);
  return { grants:page.map((row) => inspectGrant(ledger,row,now)),
    nextCursor:rows.length>limit?page.at(-1).rowid:null };
}

export function listAudit(ledger, location, grant, cursor, limit) {
  const rows = ledger.auditPage(location,grant,cursor,limit+1);
  const page = rows.slice(0,limit);
  const events = page.map(({ serial, grant_id, at, actor, event, detail }) => ({
    serial, grant:grant_id, at, actor, event, detail:JSON.parse(detail),
  }));
  return { events,nextCursor:rows.length>limit?page.at(-1).serial:null };
}
