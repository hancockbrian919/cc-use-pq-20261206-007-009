import { createPublicKey } from 'node:crypto';
import { applyAction, drainExpired, openGrant } from '../admission/lifecycle.js';
import { acceptObservation } from '../attest/intake.js';
import {
  acceptAlternative, adjudicateLateReport, alternativeTrail, createCustody, declareOutage,
  listCustodies, listLateReports, listOutages, registerConfigChange, submitAlternative,
} from '../admission/alternative.js';
import { DeskStore } from '../ledger/store.js';
import { authenticate, locationOf, readRegistry, requireRole } from '../perimeter/registry.js';
import { grantWork, observationTrail, packetTrail, poolReport, workPage } from '../query/reconcile.js';
import { certifyClosure } from '../query/closure.js';
import { certify, connectDecision, inspectGrant, listAudit, listGrants, readEndpoint } from '../query/decisions.js';
import { enumValue, integer, refuse, RequestProblem } from './contracts.js';

export function createDesk({ config, database, issuer, clock = Date.now }) {
  const registry = readRegistry(config);
  if (issuer.type!=='private' || issuer.asymmetricKeyType!=='ed25519' || !createPublicKey(issuer).equals(registry.issuer)) {
    throw new Error('private signing key does not match the registered authority');
  }
  const ledger = new DeskStore(database,registry.fingerprint);
  function scoped(header, location, roles) {
    const actor = authenticate(registry,header);
    if (roles) {
      requireRole(actor,roles,location);
    } else if (actor.location!==location) {
      refuse(403,'controller_scope','controller is not assigned to this location');
    }
    return [actor,{ ...locationOf(registry,location), skew:registry.skew }];
  }
  function grant(location,id,actor) {
    const value = ledger.get(id);
    if (!value || value.location!==location || (actor.role==='participant' && value.applicant!==actor.id)) {
      refuse(404,'grant_unknown','grant is not visible in this scope');
    }
    return value;
  }
  function operate(location, work) {
    const result = ledger.run(clock(),(now) => {
      drainExpired(ledger,issuer,location,now);
      return ledger.withSavepoint(() => work(now));
    });
    if (result instanceof RequestProblem) throw result;
    return result;
  }
  function page(after,limit) {
    return [integer(after,0,Number.MAX_SAFE_INTEGER,'after'),integer(limit,1,100,'limit')];
  }
  function observedPlane(plane) {
    return enumValue(plane,['edge','border'],'plane');
  }
  return {
    close:() => ledger.close(),
    request(token, loc, input) {
      const [actor,location] = scoped(token,loc,['participant']);
      return operate(location,(now) => openGrant(ledger,registry,location,actor,input,now));
    },
    act(token, loc, id, kind, input) {
      enumValue(kind,['approve','decline','revoke','release'],'action');
      const [actor,location] = scoped(token,loc,kind==='release'?['participant']:['approver']);
      return operate(location,(now) => applyAction(ledger,issuer,registry,location,grant(loc,id,actor),actor,kind,input,now));
    },
    jobs(token, loc, cursor=0, limit=25) {
      const [actor,location] = scoped(token,loc);
      const [after,size]=page(cursor,limit);
      return operate(location,() => workPage(ledger,location,actor.plane,after,size));
    },
    job(token, loc, id) {
      const [actor,location] = scoped(token,loc);
      return operate(location,() => grantWork(ledger,location,actor.plane,id));
    },
    report(token, loc, input) {
      const [actor,location] = scoped(token,loc);
      return operate(location,(now) => acceptObservation(ledger,location,actor,input,now));
    },
    inspect(token, loc, id) {
      const [actor,location] = scoped(token,loc,['participant','dispatcher','auditor','approver']);
      return operate(location,(now) => inspectGrant(ledger,grant(loc,id,actor),now));
    },
    grants(token, loc, cursor, limit) {
      const [actor,location] = scoped(token,loc,['participant','dispatcher','auditor','approver']);
      const [after,size] = page(cursor,limit);
      return operate(location,(now) => listGrants(ledger,loc,after,size,now,actor.role==='participant'?actor.id:null));
    },
    decision(token, loc, id, endpoint) {
      const [actor,location] = scoped(token,loc,['participant']);
      const target = readEndpoint(endpoint);
      return operate(location,(now) => connectDecision(ledger,grant(loc,id,actor),target,now));
    },
    proof(token, loc, id, endpoint) {
      const [actor,location] = scoped(token,loc,['auditor']);
      const target = readEndpoint(endpoint);
      return operate(location,(now) => certify(ledger,issuer,grant(loc,id,actor),target,now));
    },
    clearance(token, loc, id) {
      const [actor,location]=scoped(token,loc,['auditor']);
      return operate(location,(now) => certifyClosure(ledger,issuer,grant(loc,id,actor),now));
    },
    pool(token, loc) {
      const [,location] = scoped(token,loc,['dispatcher','approver','auditor']);
      return operate(location,(now) => poolReport(ledger,location,now));
    },
    commands(token, loc, id, plane) {
      const [actor,location] = scoped(token,loc,['auditor']);
      return operate(location,() => packetTrail(ledger,grant(loc,id,actor),observedPlane(plane)));
    },
    evidence(token, loc, id, plane, cursor, limit) {
      const [actor,location] = scoped(token,loc,['auditor']);
      const [after,size]=page(cursor,limit);
      return operate(location,() => observationTrail(ledger,grant(loc,id,actor),observedPlane(plane),after,size));
    },
    events(token, loc, id, cursor, limit) {
      const [actor,location] = scoped(token,loc,['auditor']);
      const [after,size] = page(cursor,limit);
      return operate(location,() => {
        if (id!==null) grant(loc,id,actor);
        return listAudit(ledger,loc,id,after,size);
      });
    },
    outage(token, loc, input) {
      const [actor,location] = scoped(token,loc,['dispatcher','approver']);
      return operate(location,(now) => declareOutage(ledger,registry,location,actor,input,now));
    },
    outages(token, loc, cursor, limit) {
      const [,location] = scoped(token,loc,['dispatcher','approver','auditor']);
      const [after,size] = page(cursor,limit);
      return operate(location,() => listOutages(ledger,location,after,size));
    },
    custody(token, loc, input) {
      const [actor,location] = scoped(token,loc,['dispatcher','approver']);
      return operate(location,(now) => createCustody(ledger,registry,location,actor,input,now));
    },
    custodies(token, loc, cursor, limit) {
      const [,location] = scoped(token,loc,['dispatcher','approver','auditor']);
      const [after,size] = page(cursor,limit);
      return operate(location,() => listCustodies(ledger,location,after,size));
    },
    altEvidence(token, loc, input) {
      const [actor,location] = scoped(token,loc,['verifier']);
      return operate(location,(now) => submitAlternative(ledger,registry,location,actor,input,now));
    },
    altEvidenceForGrant(token, loc, id, input) {
      const [actor,location] = scoped(token,loc,['verifier']);
      const claimed = input?.packet?.body?.grant;
      if (claimed !== id) refuse(404,'grant_unknown','alternative evidence is not addressed to this grant');
      return operate(location,(now) => submitAlternative(ledger,registry,location,actor,input,now));
    },
    alternativeTrail(token, loc, id, cursor, limit) {
      const [actor,location] = scoped(token,loc,['dispatcher','approver','auditor']);
      const [after,size] = page(cursor,limit);
      return operate(location,() => alternativeTrail(ledger,grant(loc,id,actor),after,size));
    },
    acceptAlternative(token, loc, id, input) {
      const [actor,location] = scoped(token,loc,['approver']);
      return operate(location,(now) =>
        acceptAlternative(ledger,registry,location,actor,grant(loc,id,actor),input,now));
    },
    configChange(token, loc, id, input) {
      const [actor,location] = scoped(token,loc,['dispatcher','approver']);
      return operate(location,(now) =>
        registerConfigChange(ledger,registry,location,actor,grant(loc,id,actor),input,now));
    },
    lateReport(token, loc, input) {
      const [actor,location] = scoped(token,loc,['dispatcher','approver','auditor']);
      return operate(location,(now) => adjudicateLateReport(ledger,registry,location,actor,input,now));
    },
    lateReports(token, loc, cursor, limit) {
      const [,location] = scoped(token,loc,['dispatcher','approver','auditor']);
      const [after,size] = page(cursor,limit);
      return operate(location,() => listLateReports(ledger,location,after,size));
    },
  };
}
