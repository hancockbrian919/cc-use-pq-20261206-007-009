import { DatabaseSync } from 'node:sqlite';
import { canonical, enumValue, fields, hash, identifier, integer, refuse } from '../service/contracts.js';
import { ipv4 } from '../perimeter/ip.js';
import { PLANES } from '../perimeter/registry.js';
import { checkJob, signObservation } from './wire.js';

export class ControllerJournal {
  #db;
  #issuer;
  #actor;
  #location;
  #privateKey;

  constructor({ database, authority, controller, location, privateKey }) {
    this.#issuer=authority;
    this.#actor=controller;
    this.#location=location;
    this.#privateKey=privateKey;
    this.#db=new DatabaseSync(database);
    const identity=hash(canonical([controller.id,controller.plane,location,controller.keyString,
      authority.export({ format:'der',type:'spki' }).toString('base64url')]));
    try {
      this.#db.exec(`
        PRAGMA busy_timeout=1000;
        PRAGMA journal_mode=WAL;
        PRAGMA synchronous=FULL;
        CREATE TABLE IF NOT EXISTS journal_identity (id INTEGER PRIMARY KEY CHECK(id=1), fingerprint TEXT) STRICT;
        CREATE TABLE IF NOT EXISTS slots (
          address TEXT PRIMARY KEY, generation INTEGER NOT NULL, grant_id TEXT NOT NULL,
          phase TEXT NOT NULL, command_hash TEXT NOT NULL, seq INTEGER NOT NULL, at INTEGER NOT NULL,
          latest TEXT NOT NULL CHECK(json_valid(latest))
        ) STRICT;
      `);
      this.#db.prepare('INSERT OR IGNORE INTO journal_identity VALUES(1,?)').run(identity);
      const current=this.#db.prepare('SELECT fingerprint FROM journal_identity WHERE id=1').get();
      if (current.fingerprint!==identity) throw new Error('journal belongs to a different controller');
    } catch (error) {
      this.#db.close();
      throw error;
    }
  }

  close() {
    this.#db.close();
  }

  observe(envelope, verdict, now) {
    const commandHash=checkJob(this.#issuer,envelope);
    const command=envelope.body;
    fields(command,['v','controller','plane','phase','grant','generation','location','fingerprint',
      'issuedAt','validUntil','policy','address'],'controller instruction');
    if (command.v!==1 || command.controller!==this.#actor.id || command.location!==this.#location ||
        enumValue(command.plane,PLANES,'plane')!==this.#actor.plane) {
      refuse(403,'work_scope','instruction does not target this controller');
    }
    identifier(command.grant,'grant');
    ipv4(command.address);
    integer(command.generation,1,Number.MAX_SAFE_INTEGER,'generation');
    integer(now,0,Number.MAX_SAFE_INTEGER,'observation time');
    if (now<command.issuedAt || (command.phase==='install' && now>=command.validUntil)) {
      refuse(409,'work_expired','instruction is outside its usable period');
    }
    this.#db.exec('BEGIN IMMEDIATE');
    try {
      const before=this.#db.prepare('SELECT * FROM slots WHERE address=?').get(command.address);
      if (before && (before.generation>command.generation ||
          (before.generation===command.generation && (before.grant_id!==command.grant ||
            (before.phase==='remove' && command.phase==='install') ||
            (before.phase===command.phase && before.command_hash!==commandHash))))) {
        refuse(409,'work_superseded','instruction crosses the durable address fence');
      }
      const prior=before?.generation===command.generation?before:null;
      if (prior && now<prior.at) refuse(409,'clock_regressed','controller observation clock has moved backwards');
      const body={
        v:1,grant:command.grant,generation:command.generation,controller:command.controller,plane:command.plane,
        location:command.location,phase:command.phase,commandHash,seq:(prior?.seq??0)+1,at:now,verdict,
      };
      const packet=signObservation(this.#privateKey,body);
      this.#db.prepare(`
        INSERT INTO slots VALUES(?,?,?,?,?,?,?,?)
        ON CONFLICT(address) DO UPDATE SET generation=excluded.generation, grant_id=excluded.grant_id,
          phase=excluded.phase,command_hash=excluded.command_hash,seq=excluded.seq,at=excluded.at,latest=excluded.latest
      `).run(command.address,command.generation,command.grant,command.phase,commandHash,body.seq,now,JSON.stringify(packet));
      this.#db.exec('COMMIT');
      return packet;
    } catch (error) {
      this.#db.exec('ROLLBACK');
      throw error;
    }
  }

  last(address) {
    ipv4(address);
    const row=this.#db.prepare('SELECT latest FROM slots WHERE address=?').get(address);
    return row?JSON.parse(row.latest):null;
  }
}
