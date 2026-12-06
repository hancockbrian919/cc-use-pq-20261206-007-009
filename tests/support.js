import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createDesk } from '../service/desk.js';
import { readRegistry } from '../perimeter/registry.js';
import { ControllerJournal } from '../attest/controller.js';
import { commandHash, signObservation } from '../attest/wire.js';
import { tasting, time, localVenue } from '../samples/venue.js';

export function setup(t) {
  const dir=mkdtempSync(join(tmpdir(),'venue-desk-'));
  const fixture=localVenue();
  const path=join(dir,'desk.sqlite');
  let now=time;
  const start=(config=fixture.config)=>createDesk({
    config,database:path,issuer:fixture.authority.privateKey,clock:()=>now,
  });
  let desk=start();
  const journals=new Map();
  const parsed=readRegistry(fixture.config);
  function journal(plane,loc=tasting) {
    const info=parsed.locations.get(loc).controllers.get(plane);
    if (!journals.has(info.id)) {
      journals.set(info.id,new ControllerJournal({
        database:join(dir,info.id+'.sqlite'),authority:fixture.authority.publicKey,controller:info,
        location:loc,privateKey:fixture.key(info.id).privateKey,
      }));
    }
    return journals.get(info.id);
  }
  t.after(()=>{
    desk?.close();
    for (const local of journals.values()) local.close();
    rmSync(dir,{ recursive:true,force:true });
  });
  return {
    ...fixture,dir,path,start,journal,
    get desk() { return desk; },
    get now() { return now; },
    advance(ms) { now+=ms; },
    restart(config=fixture.config) {
      desk?.close();
      desk=undefined;
      desk=start(config);
    },
    restartJournal(plane,loc=tasting) {
      const id=loc+'-'+plane;
      journals.get(id)?.close();
      journals.delete(id);
      return journal(plane,loc);
    },
    request(name='station',select={},actor='presenter',location=tasting) {
      return desk.request(fixture.auth(actor),location,{
        requestId:name+'-req',terminal:name,purpose:'present',duration:10_000,
        services:['slides','schedule'],...select,
      });
    },
    action(grant, action='approve', requestId=action+'-1',location=tasting) {
      return desk.act(fixture.auth(action==='release'?'presenter':'lead'),location,grant,action,{ requestId });
    },
    state(grant,location=tasting) {
      return desk.inspect(fixture.auth('reviewer'),location,grant);
    },
    jobs(plane, location=tasting) {
      return desk.jobs(fixture.auth(location+'-'+plane),location).jobs;
    },
    signed(command, { seq=1, at=now, verdict='verified', ...patch }={}) {
      const { controller,location,plane,phase,grant,generation }=command.body;
      return signObservation(fixture.key(controller).privateKey,{
        v:1, controller,location,plane,phase,grant,generation,commandHash:commandHash(command.body),
        seq,at,verdict,...patch,
      });
    },
    submit(packet, plane=packet.body.plane, location=packet.body.location) {
      return desk.report(fixture.auth(location+'-'+plane),location,packet);
    },
    observe(plane, verdict, location=tasting) {
      const [command]=this.jobs(plane,location);
      const packet=journal(plane,location).observe(command,verdict,now);
      return this.submit(packet,plane,location);
    },
    active() {
      const { grant }=this.request();
      this.action(grant);
      this.observe('edge','verified');
      this.observe('border','verified');
      assert.equal(this.state(grant).eligible,true);
      return grant;
    },
    decision(grant,endpoint=fixture.slides,actor='presenter',location=tasting) {
      return desk.decision(fixture.auth(actor),location,grant,endpoint);
    },
    pool(location=tasting) {
      return desk.pool(fixture.auth('organizer'),location);
    },
  };
}

export function fail(code,status, details) {
  return (error) => {
    assert.equal(error.code,code);
    assert.equal(error.status,status);
    if (details) assert.deepEqual(error.details,details);
    return true;
  };
}
