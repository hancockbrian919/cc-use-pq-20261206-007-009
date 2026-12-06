import { refuse } from '../service/contracts.js';
import { commandHash, decodeObservation } from './wire.js';
import { tryReleaseIfClear } from '../query/clearance-state.js';

export function acceptObservation(ledger, location, controller, envelope, now) {
  const { body, digest } = decodeObservation(controller.key,envelope);
  if (body.location!==location.id || body.controller!==controller.id || body.plane!==controller.plane) {
    refuse(403,'observation_scope','observation does not name the authenticated controller and its location');
  }
  const row = ledger.get(body.grant);
  if (!row || row.location!==location.id || row.generation!==body.generation) {
    refuse(409,'generation_unknown','observation does not match this resource generation');
  }
  const known = ledger.observation(row.id,controller.plane,body.seq);
  if (known?.digest===digest) return { repeated:true, grant:row.id, sequence:body.seq };
  const latest = ledger.latest(row.id,controller.plane);
  if (known || (latest && (latest.seq>=body.seq || latest.observed_at>body.at))) {
    refuse(409,'observation_stale','sequence and observation time cannot overwrite more recent evidence');
  }
  if ((row.state!=='installing' || body.phase!=='install') && (row.state!=='retiring' || body.phase!=='remove')) {
    refuse(409,'phase_ended','observation no longer belongs to the current phase');
  }
  const command = ledger.work(row.id,controller.plane,body.phase);
  if (body.commandHash!==commandHash(command.body)) {
    refuse(409,'command_mismatch','observation must identify the exact signed instruction');
  }
  if (body.at<command.body.issuedAt || body.at>now + location.skew) {
    refuse(422,'observation_time','observation time is outside the authorized window');
  }
  if (body.phase==='remove' && body.at>now) {
    refuse(422,'observation_time','future removal cannot certify that a slot is already clean');
  }
  if (body.phase==='install' && body.at>=row.expires_at) {
    refuse(422,'observation_time','installation was observed after authorization ended');
  }
  ledger.saveObservation(body,digest,{ body, signature:envelope.signature },now);
  ledger.audit(row,controller.id,'observed',{ plane:body.plane, phase:body.phase, seq:body.seq, verdict:body.verdict, digest },now);
  tryReleaseIfClear(ledger,row,now);
  return { repeated:false, grant:row.id, sequence:body.seq };
}
