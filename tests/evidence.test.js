import assert from 'node:assert/strict';
import { createHash, verify } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import test from 'node:test';
import { commandHash, checkJob, signDecision, signedJob } from '../attest/wire.js';
import { verifyArchive } from '../query/verify.js';
import { verifyClearance } from '../query/closure.js';
import { readRegistry } from '../perimeter/registry.js';
import { canonical } from '../service/contracts.js';
import { kitchen, tasting } from '../samples/venue.js';
import { fail, setup } from './support.js';

test('controller signatures travel on named lanes and have separate purposes from issuer jobs', (t)=>{
  const ctx=setup(t);
  const { grant }=ctx.request();
  ctx.action(grant);
  const [job]=ctx.jobs('edge');
  const expected=Buffer.from('venue-access:job:v1\n'+canonical(job.body));
  assert.equal(commandHash(job.body),createHash('sha256').update(expected).digest('hex'));
  assert.ok(verify(null,expected,ctx.authority.publicKey,Buffer.from(job.signature,'base64url')));
  assert.equal(checkJob(ctx.authority.publicKey,job),commandHash(job.body));
  assert.throws(()=>ctx.journal('border').observe(job,'verified',ctx.now),fail('work_scope',403));
  assert.throws(()=>ctx.journal('edge',kitchen).observe(job,'verified',ctx.now),fail('work_scope',403));
  const receipt=ctx.signed(job);
  assert.throws(()=>ctx.submit(receipt,'border'),fail('signature_invalid',401));
  assert.throws(()=>ctx.submit(job,'edge'),fail('invalid_input',400));
  const otherAddress=ctx.signed(job,{ location:kitchen });
  assert.throws(()=>ctx.submit(otherAddress,'edge',tasting),fail('observation_scope',403));
  const modified=structuredClone(job);
  modified.body.policy.terminal='another-device';
  assert.throws(()=>ctx.journal('edge').observe(modified,'verified',ctx.now),fail('signature_invalid',401));
  assert.deepEqual(ctx.state(grant).evidence.map(({ verdict })=>verdict),['missing','missing']);
});

test('higher sequences, time bounds and phase changes cannot be bypassed by old signed receipts', (t)=>{
  const ctx=setup(t);
  const { grant }=ctx.request();
  ctx.action(grant);
  const [job]=ctx.jobs('edge');
  const wrong=ctx.signed(job,{ commandHash:'0'.repeat(64) });
  assert.throws(()=>ctx.submit(wrong),fail('command_mismatch',409));
  const future=ctx.signed(job,{ at:ctx.now+1001 });
  assert.throws(()=>ctx.submit(future),fail('observation_time',422));
  const earlier=ctx.signed(job,{ at:ctx.now-1 });
  assert.throws(()=>ctx.submit(earlier),fail('observation_time',422));
  const valid=ctx.signed(job,{ seq:3, at:ctx.now+1 });
  assert.equal(ctx.submit(valid).repeated,false);
  assert.equal(ctx.pool().allocations[0].controllers[0].next,'wait_for_observed_time');
  const stale=ctx.signed(job,{ seq:2 });
  assert.throws(()=>ctx.submit(stale),fail('observation_stale',409));
  const conflict=ctx.signed(job,{ seq:3, at:ctx.now+1, verdict:'deviation' });
  assert.throws(()=>ctx.submit(conflict),fail('observation_stale',409));
  const backward=ctx.signed(job,{ seq:4 });
  assert.throws(()=>ctx.submit(backward),fail('observation_stale',409));
  ctx.advance(1);
  ctx.action(grant,'revoke');
  assert.equal(ctx.submit(valid).repeated,true);
  assert.throws(()=>ctx.submit(ctx.signed(job,{ seq:4 })),fail('phase_ended',409));
  const [remove]=ctx.jobs('edge');
  const clean=ctx.signed(remove,{ seq:4, verdict:'cleared' });
  assert.equal(ctx.submit(clean).sequence,4);
  assert.deepEqual(ctx.desk.commands(ctx.auth('reviewer'),tasting,grant,'edge'),{
    grant,plane:'edge',generation:1,install:job,remove,
  });
  const history=ctx.desk.evidence(ctx.auth('reviewer'),tasting,grant,'edge',0,1);
  assert.deepEqual(history.records[0].signed,valid);
  assert.equal(history.nextCursor,3);
  const tail=ctx.desk.evidence(ctx.auth('reviewer'),tasting,grant,'edge',3,1);
  assert.deepEqual(tail.records[0].signed,clean);
  assert.equal(tail.nextCursor,null);
});

test('action and closure archives can be independently checked after the address belongs to someone else', (t)=>{
  const ctx=setup(t);
  const a=ctx.active();
  const reviewer=ctx.auth('reviewer');
  const at=ctx.now;
  const open=ctx.desk.proof(reviewer,tasting,a,ctx.schedule);
  const verified=verifyArchive(ctx.config,open);
  assert.equal(verified.grant,a);
  assert.equal(verified.assessedAt,at);
  assert.deepEqual(verified.target,ctx.schedule);
  assert.throws(()=>ctx.desk.proof(reviewer,tasting,a,ctx.management),fail('decision_not_allow',409));

  ctx.advance(1);
  ctx.action(a,'revoke');
  ctx.observe('edge','cleared');
  ctx.observe('border','cleared');
  const retired=ctx.desk.clearance(reviewer,tasting,a);
  const clearance=verifyClearance(ctx.config,retired);
  assert.equal(clearance.reason,'revoke');
  assert.equal(clearance.closedAt,at+1);
  assert.deepEqual(clearance.evidence.map(({ controller })=>controller),['tasting-edge','tasting-border']);
  const { grant:b }=ctx.request('new-desk',{},'partner');
  ctx.action(b);
  ctx.observe('edge','verified');
  ctx.observe('border','verified');
  assert.equal(ctx.decision(a).decision,'deny');
  assert.equal(ctx.decision(b,ctx.slides,'partner').generation,2);
  assert.deepEqual(verifyArchive(ctx.config,open),verified);
  assert.deepEqual(verifyClearance(ctx.config,retired),clearance);
  const contaminated=structuredClone(open);
  contaminated.body.proofs[1]=contaminated.body.proofs[0];
  assert.throws(()=>verifyArchive(ctx.config,contaminated),fail('signature_invalid',401));
  const issuerSigned=signDecision(ctx.authority.privateKey,contaminated.body);
  assert.throws(()=>verifyArchive(ctx.config,issuerSigned),fail('invalid_input',400));
  const altered=structuredClone(retired);
  altered.body.slot=2;
  assert.throws(()=>verifyClearance(ctx.config,signDecision(ctx.authority.privateKey,altered.body)),fail('invalid_input',400));

  const config=join(ctx.dir,'registry.json');
  const certificate=join(ctx.dir,'certificate.json');
  writeFileSync(config,JSON.stringify(ctx.config));
  writeFileSync(certificate,JSON.stringify(retired));
  const result=spawnSync(process.execPath,['service/main.js','--registry',config,'--verify',certificate],{ encoding:'utf8' });
  assert.equal(result.status,0,result.stderr);
  assert.deepEqual(JSON.parse(result.stdout),clearance);
});

test('local controller refuses alternate signed content for an observed generation and preserves receipt through reopen', (t)=>{
  const ctx=setup(t);
  const { grant }=ctx.request();
  ctx.action(grant);
  const [job]=ctx.jobs('edge');
  const seen=ctx.journal('edge').observe(job,'verified',ctx.now);
  const alternative=signedJob(ctx.authority.privateKey,{ ...job.body, fingerprint:'1'.repeat(64) });
  assert.throws(()=>ctx.journal('edge').observe(alternative,'verified',ctx.now),fail('work_superseded',409));
  assert.equal(ctx.state(grant).evidence[0].verdict,'missing');
  const resumed=ctx.restartJournal('edge');
  assert.deepEqual(resumed.last(job.body.address),seen);
  ctx.submit(resumed.last(job.body.address));
  assert.equal(ctx.state(grant).evidence[0].sequence,1);
  assert.throws(()=>resumed.observe(job,'verified',ctx.now-1),fail('work_expired',409));
  assert.equal(resumed.observe(job,'deviation',ctx.now).body.seq,2);
});

test('trusted registry rejects overlaps, shared signing identities and out-of-pool reservations', (t)=>{
  const ctx=setup(t);
  function mutated(change) {
    const copy=structuredClone(ctx.config);
    change(copy);
    return copy;
  }
  assert.throws(()=>readRegistry(mutated((v)=>{ v.locations[1].cidr=v.locations[0].cidr; })),/overlapping/);
  assert.throws(()=>readRegistry(mutated((v)=>{ v.locations[0].spareSlots=[0]; })),/reserved slot/);
  assert.throws(()=>readRegistry(mutated((v)=>{ v.locations[0].controllers.edge.key=v.issuer; })),/signing key/);
  assert.throws(()=>readRegistry(mutated((v)=>{ v.services[0].address='10.42.0.1'; })),/address pool/);
  assert.throws(()=>readRegistry(mutated((v)=>{ v.locations[0].cidr='10.42.0.1/30'; })),/network address/);
  assert.throws(()=>readRegistry(mutated((v)=>{ v.locations[0].cidr='10.042.0.1/30'; })),/IPv4/);
  const a=ctx.active();
  ctx.restart(mutated((v)=>{ v.locations.reverse(); v.services.reverse(); v.principals.reverse(); }));
  assert.equal(ctx.decision(a).decision,'allow');
  assert.throws(()=>ctx.restart(mutated((v)=>{ v.services[0].port++; })),/trusted registry differs/);
  ctx.restart();
  assert.equal(ctx.decision(a).decision,'allow');
});
