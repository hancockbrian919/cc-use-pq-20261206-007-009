import { fields, hex, identifier, integer, invalid, list, refuse } from '../service/contracts.js';
import { checkJob, decodeObservation, signDecision, checkDecision } from '../attest/wire.js';
import { locationOf, PLANES, readRegistry } from '../perimeter/registry.js';
import { addressAt } from '../perimeter/ip.js';

export function certifyClosure(ledger, issuer, row, now) {
  if (row.state!=='closed' || !row.slot) {
    refuse(409,'closure_unproven','only an allocated and cleared grant can be certified');
  }
  const proofs=PLANES.map((plane)=>{
    const item=ledger.latest(row.id,plane);
    if (item?.phase!=='remove' || item.verdict!=='cleared' || item.received_at>row.closed_at) {
      refuse(409,'closure_unproven','allocation does not have all clearance evidence');
    }
    return {
      command:ledger.work(row.id,plane,'remove'),
      observation:JSON.parse(item.packet),
      observedAt:item.observed_at,
      receivedAt:item.received_at,
      digest:item.digest,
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
  if (!['revoke','release','expired'].includes(body.reason)) invalid('invalid retirement reason');
}

function verifyProof(registry, location, plane, body, proof) {
  fields(proof,['command','observation','observedAt','receivedAt','digest'],'clearance proof');
  const controller=location.controllers.get(plane);
  const commandDigest=checkJob(registry.issuer,proof.command);
  const job=proof.command.body;
  if (job.v!==1 || job.plane!==plane || job.controller!==controller.id || job.phase!=='remove' ||
      job.location!==location.id || job.grant!==body.grant || job.generation!==body.generation ||
      job.fingerprint!==body.fingerprint || job.address!==addressAt(location.subnet,body.slot) ||
      job.policy!==null || job.validUntil!==null || job.issuedAt!==body.retiredAt) {
    invalid('removal job differs from this clearance');
  }
  const { body:record, digest }=decodeObservation(controller.key,proof.observation);
  const received=integer(proof.receivedAt,body.retiredAt,body.closedAt,'receipt time');
  if (record.controller!==controller.id || record.location!==location.id || record.plane!==plane ||
      record.grant!==body.grant || record.generation!==job.generation || record.phase!=='remove' ||
      record.verdict!=='cleared' || record.commandHash!==commandDigest || record.at!==proof.observedAt ||
      digest!==proof.digest || record.at<body.retiredAt || record.at>received) {
    invalid('signed observation differs from this clearance');
  }
  return { controller:controller.id, sequence:record.seq, digest };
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
  hex(body.fingerprint,'policy fingerprint');
  verifyTimes(body);
  const proofs=list(body.proofs,2,2,'independent clearance proofs');
  const evidence=PLANES.map((plane,index)=>verifyProof(registry,location,plane,body,proofs[index]));
  return {
    grant:body.grant, location:location.id, address:addressAt(location.subnet,slot), generation:body.generation,
    closedAt:body.closedAt, reason:body.reason, digest, evidence,
  };
}
