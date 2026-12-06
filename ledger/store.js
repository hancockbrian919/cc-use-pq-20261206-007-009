import { DatabaseSync } from 'node:sqlite';
import { integer, refuse, RequestProblem } from '../service/contracts.js';
import { schema, migrationV2, schemaVersion } from './schema.js';

export class DeskStore {
  #db;
  #statements = new Map();

  constructor(path, fingerprint) {
    this.#db = new DatabaseSync(path);
    try {
      this.#db.exec('PRAGMA busy_timeout=1000; PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL');
      this.#transaction(() => {
        const { user_version: version } = this.#db.prepare('PRAGMA user_version').get();
        if (version === 0) {
          const other = this.#db.prepare("SELECT name FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' LIMIT 1").get();
          if (other) throw new Error('database does not belong to this application');
          this.#db.exec(schema);
          this.#stmt('INSERT INTO controller_state VALUES(1,?,0)').run(fingerprint);
          this.#db.exec('PRAGMA user_version=' + schemaVersion);
        } else if (version === 1) {
          if (this.#stmt('SELECT registry FROM controller_state WHERE singleton=1').get()?.registry !== fingerprint) {
            throw new Error('ledger version or trusted registry differs from the existing database');
          }
          this.#db.exec(migrationV2);
          this.#db.exec('PRAGMA user_version=' + schemaVersion);
        } else if (version !== schemaVersion ||
            this.#stmt('SELECT registry FROM controller_state WHERE singleton=1').get()?.registry !== fingerprint) {
          throw new Error('ledger version or trusted registry differs from the existing database');
        }
      });
    } catch (error) {
      this.close();
      throw error;
    }
  }

  #stmt(sql) {
    if (!this.#statements.has(sql)) this.#statements.set(sql, this.#db.prepare(sql));
    return this.#statements.get(sql);
  }

  #transaction(work) {
    let began = false;
    try {
      this.#db.exec('BEGIN IMMEDIATE');
      began = true;
      const reply = work();
      this.#db.exec('COMMIT');
      return reply;
    } catch (error) {
      if (began) this.#db.exec('ROLLBACK');
      if ((error.errcode & 255) === 5) refuse(503, 'ledger_busy', 'operation can be retried');
      throw error;
    }
  }

  run(wallTime, work) {
    integer(wallTime, 0, Number.MAX_SAFE_INTEGER - 172_800_000, 'system clock');
    return this.#transaction(() => {
      const { moment } = this.#stmt('SELECT moment FROM controller_state WHERE singleton=1').get();
      const now = Math.max(moment, wallTime);
      if (now !== moment) this.#stmt('UPDATE controller_state SET moment=? WHERE singleton=1').run(now);
      return work(now);
    });
  }

  withSavepoint(work) {
    this.#db.exec('SAVEPOINT operation');
    try {
      const result = work();
      this.#db.exec('RELEASE operation');
      return result;
    } catch (error) {
      if (!(error instanceof RequestProblem)) throw error;
      this.#db.exec('ROLLBACK TO operation; RELEASE operation');
      return error;
    }
  }

  close() {
    this.#db.close();
    this.#statements.clear();
  }

  get(id) {
    return this.#stmt('SELECT * FROM grants WHERE id=?').get(id);
  }

  byRequest(location, applicant, key) {
    return this.#stmt('SELECT * FROM grants WHERE location=? AND applicant=? AND request_id=?')
      .get(location, applicant, key);
  }

  byTerminal(location, terminal) {
    return this.#stmt("SELECT id FROM grants WHERE location=? AND terminal=? AND state!='closed'").get(location, terminal);
  }

  openRequest(id, location, actor, request, now) {
    this.#stmt(`
      INSERT INTO grants(id,location,applicant,terminal,request_id,request,requested_at,state)
      VALUES(?,?,?,?,?,?,?,'requested')
    `).run(id, location, actor, request.terminal, request.requestId, JSON.stringify(request), now);
  }

  occupied(location) {
    return this.#stmt("SELECT slot FROM grants WHERE location=? AND state IN ('installing','retiring')")
      .all(location).map(({ slot }) => slot);
  }

  slotOccupants(location) {
    return this.#stmt(`
      SELECT id,slot,generation,state,policy,expires_at,retirement FROM grants
      WHERE location=? AND state IN ('installing','retiring') ORDER BY slot
    `).all(location);
  }

  pendingCount(location) {
    return this.#stmt("SELECT COUNT(*) AS total FROM grants WHERE location=? AND state='requested'").get(location).total;
  }

  readObservations(grant,plane,sequence,limit) {
    return this.#stmt(`
      SELECT seq,digest,received_at,packet FROM observations
      WHERE grant_id=? AND plane=? AND seq>? ORDER BY seq LIMIT ?
    `).all(grant,plane,sequence,limit);
  }

  nextGeneration(location, slot) {
    return this.#stmt('SELECT COALESCE(MAX(generation),0)+1 AS value FROM grants WHERE location=? AND slot=?')
      .get(location, slot).value;
  }

  install(id, slot, generation, policy, fingerprint, begins, until) {
    this.#stmt(`
      UPDATE grants SET state='installing',slot=?,generation=?,policy=?,fingerprint=?,approved_at=?,expires_at=?
      WHERE id=? AND state='requested'
    `).run(slot, generation, JSON.stringify(policy), fingerprint, begins, until, id);
  }

  retire(id, reason, now) {
    this.#stmt("UPDATE grants SET state='retiring', retirement=?, retired_at=? WHERE id=? AND state='installing'")
      .run(reason, now, id);
  }

  closeGrant(id, reason, now) {
    this.#stmt("UPDATE grants SET state='closed', retirement=COALESCE(retirement,?), closed_at=? WHERE id=?")
      .run(reason, now, id);
  }

  expired(location, now) {
    return this.#stmt(`
      SELECT * FROM grants WHERE location=? AND state='installing' AND expires_at<=?
      ORDER BY expires_at,id
    `).all(location, now);
  }

  action(id, actor, requestId) {
    return this.#stmt('SELECT * FROM actions WHERE grant_id=? AND actor=? AND request_id=?')
      .get(id, actor, requestId);
  }

  saveAction(id, actor, requestId, operation, payload, result) {
    this.#stmt('INSERT INTO actions VALUES(?,?,?,?,?,?)')
      .run(id, actor, requestId, operation, JSON.stringify(payload), JSON.stringify(result));
  }

  saveWork(id, plane, phase, envelope) {
    this.#stmt('INSERT INTO work VALUES(?,?,?,?)').run(id, plane, phase, JSON.stringify(envelope));
  }

  work(id, plane, phase) {
    const row = this.#stmt('SELECT packet FROM work WHERE grant_id=? AND plane=? AND phase=?').get(id, plane, phase);
    return row ? JSON.parse(row.packet) : null;
  }

  controllerJobs(location, plane, after, limit) {
    return this.#stmt(`
      SELECT w.packet,g.slot FROM work AS w JOIN grants AS g ON g.id=w.grant_id
      WHERE g.location=? AND w.plane=? AND g.slot>?
        AND ((g.state='installing' AND w.phase='install') OR (g.state='retiring' AND w.phase='remove'))
      ORDER BY g.slot LIMIT ?
    `).all(location,plane,after,limit);
  }

  observation(id, plane, seq) {
    return this.#stmt('SELECT * FROM observations WHERE grant_id=? AND plane=? AND seq=?').get(id, plane, seq);
  }

  latest(id, plane) {
    return this.#stmt('SELECT * FROM observations WHERE grant_id=? AND plane=? ORDER BY seq DESC LIMIT 1').get(id, plane);
  }

  saveObservation(record, fingerprint, envelope, now) {
    const { grant, plane, seq, phase, verdict, at } = record;
    this.#stmt('INSERT INTO observations VALUES(?,?,?,?,?,?,?,?,?)')
      .run(grant, plane, seq, phase, verdict, at, now, fingerprint, JSON.stringify(envelope));
  }

  audit(row, actor, event, details, at) {
    this.#stmt('INSERT INTO audit(location,grant_id,actor,event,detail,at) VALUES(?,?,?,?,?,?)')
      .run(row.location,row.id,actor,event,JSON.stringify(details),at);
  }

  auditPage(location, grant, cursor, size) {
    if (grant === null) {
      return this.#stmt('SELECT * FROM audit WHERE location=? AND serial>? ORDER BY serial LIMIT ?').all(location,cursor,size);
    }
    return this.#stmt('SELECT * FROM audit WHERE grant_id=? AND serial>? ORDER BY serial LIMIT ?').all(grant,cursor,size);
  }

  grantPage(location, cursor, size, applicant = null) {
    if (applicant !== null) {
      return this.#stmt('SELECT rowid, * FROM grants WHERE location=? AND applicant=? AND rowid>? ORDER BY rowid LIMIT ?')
        .all(location, applicant, cursor, size);
    }
    return this.#stmt('SELECT rowid, * FROM grants WHERE location=? AND rowid>? ORDER BY rowid LIMIT ?').all(location,cursor,size);
  }

  // ---- control-side loss of contact -------------------------------------------------
  saveOutage(r) {
    this.#stmt(`
      INSERT INTO outages(id,location,grant_id,slot,generation,plane,controller_id,reason,request_id,actor,at)
      VALUES(?,?,?,?,?,?,?,?,?,?,?)
    `).run(r.id,r.location,r.grant,r.slot,r.generation,r.plane,r.controller,r.reason,r.requestId,r.actor,r.at);
  }

  outageForScope(grant, plane) {
    return this.#stmt('SELECT * FROM outages WHERE grant_id=? AND plane=? ORDER BY serial DESC LIMIT 1').get(grant, plane);
  }

  outageByRequest(grant, actor, requestId) {
    return this.#stmt('SELECT * FROM outages WHERE grant_id=? AND actor=? AND request_id=?')
      .get(grant, actor, requestId);
  }

  outagesForGrant(grant) {
    return this.#stmt('SELECT * FROM outages WHERE grant_id=? ORDER BY serial').all(grant);
  }

  outagePage(location, cursor, limit) {
    return this.#stmt('SELECT * FROM outages WHERE location=? AND serial>? ORDER BY serial LIMIT ?')
      .all(location, cursor, limit);
  }

  // ---- port custody -----------------------------------------------------------------
  saveCustody(r, receipt) {
    this.#stmt(`
      INSERT INTO custodies(id,location,grant_id,slot,generation,address,custodian,reason,request_id,actor,status,receipt,started_at)
      VALUES(?,?,?,?,?,?,?,?,?,?, 'held', ?, ?)
    `).run(r.id,r.location,r.grant,r.slot,r.generation,r.address,r.custodian,r.reason,r.requestId,r.actor,
      receipt === undefined ? null : JSON.stringify(receipt), r.at);
  }

  custodyByRequest(grant, actor, requestId) {
    return this.#stmt('SELECT * FROM custodies WHERE grant_id=? AND actor=? AND request_id=?')
      .get(grant, actor, requestId);
  }

  activeCustody(grant) {
    return this.#stmt("SELECT * FROM custodies WHERE grant_id=? AND status='held' ORDER BY serial DESC LIMIT 1").get(grant);
  }

  custodiesForGrant(grant) {
    return this.#stmt('SELECT * FROM custodies WHERE grant_id=? ORDER BY serial').all(grant);
  }

  custodyPage(location, cursor, limit) {
    return this.#stmt('SELECT * FROM custodies WHERE location=? AND serial>? ORDER BY serial LIMIT ?')
      .all(location, cursor, limit);
  }

  // ---- alternative independent evidence ---------------------------------------------
  saveAltEvidence(r, packet) {
    this.#stmt(`
      INSERT INTO alt_evidence(id,location,grant_id,slot,generation,plane,inspector,seq,phase,verdict,
        observed_at,received_at,digest,packet)
      VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
    `).run(r.id,r.location,r.grant,r.slot,r.generation,r.plane,r.inspector,r.seq,r.phase,r.verdict,
      r.at, r.receivedAt, r.digest, JSON.stringify(packet));
    return this.altById(r.id);
  }

  altById(id) {
    return this.#stmt('SELECT * FROM alt_evidence WHERE id=?').get(id);
  }

  altBySeq(grant, plane, inspector, seq) {
    return this.#stmt('SELECT * FROM alt_evidence WHERE grant_id=? AND plane=? AND inspector=? AND seq=?')
      .get(grant, plane, inspector, seq);
  }

  latestAlt(grant, plane) {
    return this.#stmt('SELECT * FROM alt_evidence WHERE grant_id=? AND plane=? ORDER BY serial DESC LIMIT 1').get(grant, plane);
  }

  latestAltByInspector(grant, plane, inspector) {
    return this.#stmt('SELECT * FROM alt_evidence WHERE grant_id=? AND plane=? AND inspector=? ORDER BY serial DESC LIMIT 1')
      .get(grant, plane, inspector);
  }

  latestAcceptedAlt(grant, plane) {
    return this.#stmt("SELECT * FROM alt_evidence WHERE grant_id=? AND plane=? AND accepted_at IS NOT NULL ORDER BY serial DESC LIMIT 1")
      .get(grant, plane);
  }

  altTrail(grant, cursor, limit) {
    return this.#stmt('SELECT * FROM alt_evidence WHERE grant_id=? AND serial>? ORDER BY serial LIMIT ?')
      .all(grant, cursor, limit);
  }

  markAltAccepted(serial, actor, requestId, at) {
    this.#stmt('UPDATE alt_evidence SET accepted_at=?, accepted_by=?, accept_request_id=? WHERE serial=?')
      .run(at, actor, requestId, serial);
  }

  // ---- configuration change that may invalidate surviving evidence --------------------
  saveConfigChange(r) {
    this.#stmt(`
      INSERT INTO config_changes(id,location,grant_id,slot,generation,plane,kind,detail,request_id,actor,at)
      VALUES(?,?,?,?,?,?,?,?,?,?,?)
    `).run(r.id,r.location,r.grant,r.slot,r.generation,r.plane,r.kind,r.detail,r.requestId,r.actor,r.at);
  }

  configChangeByRequest(grant, actor, requestId) {
    return this.#stmt('SELECT * FROM config_changes WHERE grant_id=? AND actor=? AND request_id=?')
      .get(grant, actor, requestId);
  }

  configChangeById(id) {
    return this.#stmt('SELECT * FROM config_changes WHERE id=?').get(id);
  }

  latestConfigChange(grant, plane) {
    return this.#stmt('SELECT * FROM config_changes WHERE grant_id=? AND plane IN (?, \'both\') ORDER BY serial DESC LIMIT 1')
      .get(grant, plane);
  }

  configChangePage(grant, cursor, limit) {
    return this.#stmt('SELECT * FROM config_changes WHERE grant_id=? AND serial>? ORDER BY serial LIMIT ?')
      .all(grant, cursor, limit);
  }

  // ---- late original-controller reports ---------------------------------------------
  saveLateReport(r, packet, adjudication) {
    this.#stmt(`
      INSERT INTO late_reports(id,location,grant_id,plane,generation,digest,packet,adjudication,actor,arrived_at)
      VALUES(?,?,?,?,?,?,?,?,?,?)
    `).run(r.id,r.location,r.grant,r.plane,r.generation,r.digest,JSON.stringify(packet),
      JSON.stringify(adjudication),r.actor,r.at);
  }

  lateByDigest(digest) {
    return this.#stmt('SELECT * FROM late_reports WHERE digest=?').get(digest);
  }

  lateReportPage(location, cursor, limit) {
    return this.#stmt('SELECT * FROM late_reports WHERE location=? AND serial>? ORDER BY serial LIMIT ?')
      .all(location, cursor, limit);
  }

  occupantAtSlot(location, slot) {
    return this.#stmt(`
      SELECT * FROM grants WHERE location=? AND slot=? AND state IN ('installing','retiring')
      ORDER BY rowid DESC LIMIT 1
    `).get(location, slot);
  }
}
