import { canonical, fields, hash, integer, invalid, list } from '../service/contracts.js';
import { locationOf, PLANES, readRegistry } from '../perimeter/registry.js';
import { includes } from '../perimeter/ip.js';
import { matchEndpoint, resolvePurpose } from '../perimeter/policy.js';
import { checkDecision, checkJob, decodeObservation } from '../attest/wire.js';
import { readEndpoint } from './decisions.js';

function inspectPolicy(registry, location, command, result) {
  const policy = command.policy;
  fields(policy,['grant','location','subject','terminal','generation','address','network','purpose','services','defaultDecision'],'policy');
  if (command.fingerprint!==hash(canonical(policy)) || policy.grant!==result.grant ||
      policy.location!==location.id || policy.terminal!==result.terminal || policy.generation!==result.generation ||
      policy.network!==location.subnet.cidr || !includes(location.subnet,policy.address) ||
      policy.address!==result.source || command.address!==result.source || policy.defaultDecision!=='deny') {
    invalid('signed policy does not match the recorded admission');
  }
  const allowed = resolvePurpose(registry,location,{
    purpose:policy.purpose, duration:command.validUntil-command.issuedAt,
    services:policy.services.map(({ id }) => id),
  });
  if (canonical(allowed)!==canonical(policy.services) || !matchEndpoint(policy,result.target)) {
    invalid('policy does not authorize the recorded destination');
  }
}

export function verifyArchive(config, archive) {
  const registry = readRegistry(config);
  const archiveDigest = checkDecision(registry.issuer,archive);
  const { body } = archive;
  fields(body,['version','result','proofs'],'certified decision');
  integer(body.version,1,1,'certificate version');
  const result = body.result;
  fields(result,['grant','location','terminal','generation','source','target','assessedAt','expiresAt','decision','reason','evidence'],
    'certified result');
  readEndpoint(result.target);
  if (result.decision!=='allow' || result.reason!=='authorized_service' || result.expiresAt<=result.assessedAt) {
    invalid('certificate does not record an eligible admission');
  }
  const location = locationOf(registry,result.location);
  const proofs = list(body.proofs,2,2,'certified evidence');
  let common;
  for (const [i, plane] of PLANES.entries()) {
    const proof = proofs[i];
    fields(proof,['command','receipt'],'proof');
    const controller = location.controllers.get(plane);
    const digest = checkJob(registry.issuer,proof.command);
    const command = proof.command.body;
    if (command.v!==1 || command.plane!==plane || command.controller!==controller.id ||
        command.grant!==result.grant || command.location!==location.id || command.generation!==result.generation ||
        command.phase!=='install' || command.issuedAt>result.assessedAt || command.validUntil!==result.expiresAt) {
      invalid('command scope does not correspond to the admitted target');
    }
    inspectPolicy(registry,location,command,result);
    if (common && command.fingerprint!==common) invalid('controllers did not confirm the same policy');
    common = command.fingerprint;
    const receipt = decodeObservation(controller.key,proof.receipt);
    const expected = result.evidence?.[i];
    if (receipt.body.controller!==controller.id || receipt.body.plane!==plane ||
        receipt.body.grant!==result.grant || receipt.body.location!==location.id ||
        receipt.body.generation!==result.generation || receipt.body.phase!=='install' ||
        receipt.body.commandHash!==digest || receipt.body.verdict!=='verified' ||
        receipt.body.at<command.issuedAt || receipt.body.at>result.assessedAt ||
        !expected || expected.plane!==plane || expected.phase!=='install' || expected.verdict!=='verified' ||
        expected.digest!==receipt.digest || expected.sequence!==receipt.body.seq ||
        expected.observedAt!==receipt.body.at || expected.receivedAt>result.assessedAt) {
      invalid('independent receipt is not proof of this admission');
    }
  }
  return { digest:archiveDigest, grant:result.grant, target:result.target, assessedAt:result.assessedAt };
}
