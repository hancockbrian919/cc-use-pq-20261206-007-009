import { fields, identifier, integer, invalid, list, refuse } from '../service/contracts.js';
import { locationOf, PLANES, readRegistry } from '../perimeter/registry.js';
import { addressAt } from '../perimeter/ip.js';
import { checkDecision, checkJob, decodeObservation, decodeAlternative, signDecision } from '../attest/wire.js';
import { clearanceBasis } from './clearance-state.js';

export function certifyClosure(ledger, issuer, row, now) {
  if (row.state!=='closed' || !row.slot) {
    refuse(409,'closure_unproven','only an allocated and cleared grant can be certified');
  }
  const proofs=PLANES.map((plane)=>{
    const basis=clearanceBasis(ledger,row,plane);
    if (!basis.lane || basis.verdict!=='cleared' || !basis.current) {
      refuse(409,'closure_unproven','allocation does not have current residual-state evidence for both sides');
    }
    const command=ledger.work(row.id,plane,'remove');
    if (!command) throw new Error('closed allocation is missing its removal instruction');
    if (basis.lane==='controller') {
      const item=ledger.latest(row.id,plane);
      if (item?.phase!=='remove' || item.verdict!=='cleared' || item.received_at>row.closed_at) {
        refuse(409,'closure_unproven','controller clearance receipt is not current for this closure');
      }
      return {
        kind:'controller',
        command,
        observation:basis.packet,
        observedAt:basis.observedAt,
        receivedAt:basis.receivedAt,
        digest:basis.digest,
      };
    }
    const evidence=ledger.altById(basis.evidenceId);
    if (!evidence || evidence.accepted_at===null || evidence.received_at>row.closed_at) {
      refuse(409,'closure_unproven','alternative clearance evidence is not accepted for this closure');
    }
    return {
      kind:'alternative',
      command,
      attestation:basis.packet,
      acceptance:{ requestId:evidence.accept_request_id, actor:evidence.accepted_by, at:evidence.accepted_at },
      observedAt:basis.observedAt,
      receivedAt:basis.receivedAt,
      digest:basis.digest,
      inspector:basis.inspector,
    };
  });
  const body={
    version:1, type:'clearance', grant:row.id, location:row.location, slot:row.slot, generation:row.generation,
    retiredAt:row.retired_at, closedAt:row.closed_at, fingerprint:row.fingerprint,
    reason:row.retirement, asOf:now, proofs,
  };
  return signDecision(issuer,body);
}

function verifyTimes(body) {
  const last=Number.MAX_SAFE_INTEGER;
  const retired=integer(body.retiredAt,0,last,'retirement timestamp');
  const closed=integer(body.closedAt,retired,last,'closure timestamp');
  integer(body.asOf,closed,last,'certificate timestamp');
  if (!['revoke','release','expired','cleared','decline'].includes(body.reason)) invalid('invalid retirement reason');
  return { retired, closed };
}

// Structural checks shared by every removal proof: the signed removal instruction must be
// the exact job issued at retirement for this slot generation and policy fingerprint.
function verifyRemovalJob(registry, location, body, proof) {
  const commandDigest=checkJob(registry.issuer,proof.command);
  const job=proof.command.body;
  if (job.v!==1 || job.phase!=='remove' || job.location!==location.id || job.grant!==body.grant ||
      job.generation!==body.generation || job.fingerprint!==body.fingerprint ||
      job.address!==addressAt(location.subnet,body.slot) || job.policy!==null || job.validUntil!==null ||
      job.issuedAt!==body.retiredAt) {
    invalid('removal job differs from this clearance');
  }
  return { commandDigest, job };
}

function verifyControllerProof(registry, location, body, plane, proof, times) {
  const controller=location.controllers.get(plane);
  fields(proof, proof.kind ? ['kind','command','observation','observedAt','receivedAt','digest']
    : ['command','observation','observedAt','receivedAt','digest'], 'clearance proof');
  if (proof.kind !== undefined && proof.kind !== 'controller') invalid('unsupported clearance proof kind');
  const { commandDigest, job } = verifyRemovalJob(registry, location, body, proof);
  if (job.plane!==plane || job.controller!==controller.id) invalid('removal job targets another side');
  const { body:record, digest }=decodeObservation(controller.key,proof.observation);
  const received=integer(proof.receivedAt,times.retired,times.closed,'receipt time');
  if (record.controller!==controller.id || record.location!==location.id || record.plane!==plane ||
      record.grant!==body.grant || record.generation!==job.generation || record.phase!=='remove' ||
      record.verdict!=='cleared' || record.commandHash!==commandDigest || record.at!==proof.observedAt ||
      digest!==proof.digest || record.at<body.retiredAt || record.at>received) {
    invalid('signed observation differs from this clearance');
  }
  return { plane, kind:'controller', controller:controller.id, sequence:record.seq, digest };
}

function verifyAlternativeProof(registry, location, body, plane, proof, times) {
  fields(proof,['kind','command','attestation','acceptance','observedAt','receivedAt','digest',
    'inspector'],'alternative clearance proof');
  if (proof.kind!=='alternative') invalid('alternative proof must declare kind');
  const sideController=location.controllers.get(plane);
  const { commandDigest, job } = verifyRemovalJob(registry, location, body, proof);
  if (job.plane!==plane || job.controller!==sideController.id) {
    invalid('alternative coverage must name the registered controller side it replaces');
  }
  const verifier=registry.principalById.get(proof.inspector);
  if (!verifier || verifier.role!=='verifier' || !verifier.key ||
      !verifier.locations.includes(location.id)) {
    invalid('alternative inspector is not a registered independent verifier for this location');
  }
  const { body:record, digest }=decodeAlternative(verifier.key,proof.attestation);
  const received=integer(proof.receivedAt,times.retired,times.closed,'evidence receipt time');
  integer(proof.observedAt,times.retired,received,'evidence observation time');
  fields(proof.acceptance,['requestId','actor','at'],'evidence acceptance');
  const accepter=registry.principalById.get(proof.acceptance.actor);
  if (!accepter || accepter.role!=='approver' || !accepter.locations.includes(location.id)) {
    invalid('alternative evidence must be accepted by a registered approver for this location');
  }
  integer(proof.acceptance.at,received,times.closed,'acceptance time');
  if (record.v!==1 || record.location!==location.id || record.grant!==body.grant ||
      record.generation!==body.generation || record.plane!==plane ||
      record.controller!==sideController.id || record.inspector!==verifier.id ||
      record.phase!=='remove' || record.verdict!=='cleared' ||
      record.commandHash!==commandDigest || record.fingerprint!==body.fingerprint ||
      record.address!==addressAt(location.subnet,body.slot) || record.seq<1 ||
      record.at!==proof.observedAt || digest!==proof.digest ||
      record.at<body.retiredAt || record.at>received) {
    invalid('signed alternative evidence differs from this clearance');
  }
  if (proof.acceptance.requestId && !/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(proof.acceptance.requestId)) {
    invalid('invalid acceptance request id');
  }
  return { plane, kind:'alternative', controller:sideController.id, inspector:verifier.id,
    sequence:record.seq, digest };
}

export function verifyClearance(config, packet) {
  const registry=readRegistry(config);
  const digest=checkDecision(registry.issuer,packet);
  const { body }=packet;
  fields(body,['version','type','grant','location','slot','generation','retiredAt','closedAt','fingerprint','reason','asOf','proofs'],
    'clearance certificate');
  if (body.version!==1 || body.type!=='clearance') invalid('unsupported clearance certificate');
  const location=locationOf(registry,identifier(body.location,'location'));
  const slot=integer(body.slot,1,location.subnet.hosts,'slot');
  if (location.spareSlots.includes(slot)) invalid('cannot certify a reserved slot');
  identifier(body.grant,'grant');
  integer(body.generation,1,Number.MAX_SAFE_INTEGER,'generation');
  if (!/^[0-9a-f]{64}$/.test(body.fingerprint)) invalid('policy fingerprint must be a lowercase sha-256 hex');
  const times=verifyTimes(body);
  const proofs=list(body.proofs,2,2,'independent clearance proofs');
  const evidence=PLANES.map((plane,index)=>{
    const proof=proofs[index];
    if (proof?.kind==='alternative') {
      return verifyAlternativeProof(registry,location,body,plane,proof,times);
    }
    return verifyControllerProof(registry,location,body,plane,proof,times);
  });
  return {
    grant:body.grant, location:location.id, address:addressAt(location.subnet,slot), generation:body.generation,
    closedAt:body.closedAt, reason:body.reason, digest, evidence,
  };
}
