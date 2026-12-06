import assert from 'node:assert/strict';
import test from 'node:test';
import { kitchen, tasting } from '../samples/venue.js';
import { setup, fail } from './support.js';

test('signed path remains unavailable until both planes have verified the exact policy', (t)=>{
  const ctx=setup(t);
  const { grant }=ctx.request();
  assert.equal(ctx.decision(grant).reason,'waiting_for_approval');
  const approve=ctx.action(grant);
  assert.equal(approve.state,'installing');
  assert.deepEqual(ctx.action(grant),{ ...approve,repeated:true });
  assert.equal(ctx.pool().capacity,1);
  assert.equal(ctx.pool().available,0);
  const edge=ctx.jobs('edge')[0].body;
  const border=ctx.jobs('border')[0].body;
  assert.equal(edge.address,'10.42.0.1');
  assert.equal(edge.fingerprint,border.fingerprint);
  assert.equal(edge.validUntil,ctx.now+10_000);
  assert.notEqual(edge.controller,border.controller);
  assert.deepEqual(edge.policy.services.map(({ id })=>id),['schedule','slides']);

  ctx.observe('edge','verified');
  const partial=ctx.decision(grant);
  assert.equal(partial.reason,'verification_pending');
  assert.deepEqual(partial.evidence.map(({ verdict })=>verdict),['verified','missing']);
  ctx.observe('border','verified');
  const full=ctx.decision(grant);
  assert.equal(full.decision,'allow');
  assert.equal(full.source,'10.42.0.1');
  assert.equal(full.generation,1);
  assert.equal(ctx.decision(grant,ctx.management).reason,'destination_denied');
  assert.equal(ctx.decision(grant,{ ...ctx.slides,port:80 }).decision,'deny');
  assert.equal(ctx.decision(grant,ctx.schedule).decision,'allow');
});

test('positive evidence can recover a deviation without granting an unrelated destination', (t)=>{
  const ctx=setup(t);
  const grant=ctx.active();
  assert.deepEqual(ctx.pool().allocations[0].controllers.map(({ next })=>next),['none','none']);
  ctx.observe('border','deviation');
  assert.equal(ctx.decision(grant).reason,'isolation_deviation');
  const [entry]=ctx.pool().allocations;
  assert.deepEqual(entry.controllers.map(({ next })=>next),['none','correct_deviation']);
  assert.equal(ctx.state(grant).eligible,false);
  ctx.advance(10);
  ctx.observe('border','verified');
  assert.equal(ctx.decision(grant).decision,'allow');
  assert.equal(ctx.decision(grant,ctx.management).decision,'deny');
  assert.equal(ctx.pool().installing,1);
});

test('single-slot overlap cannot bypass independent cleanup, and old control is fenced off', (t)=>{
  const ctx=setup(t);
  const a=ctx.active();
  const install=ctx.jobs('edge')[0];
  const { grant:b }=ctx.request('next-desk');
  assert.throws(()=>ctx.action(b),fail('pool_full',409));
  assert.equal(ctx.action(a,'revoke').state,'retiring');
  assert.equal(ctx.decision(a).reason,'inactive');
  assert.throws(()=>ctx.action(a,'approve','again'),fail('approval_closed',409));
  assert.deepEqual(ctx.pool().allocations[0].controllers.map(({ next })=>next),['verify_removal','verify_removal']);
  ctx.observe('edge','cleared');
  ctx.observe('border','residual');
  assert.throws(()=>ctx.action(b),fail('pool_full',409));
  assert.deepEqual(ctx.pool().allocations[0].controllers.map(({ next })=>next),['none','clear_residual']);
  assert.throws(()=>ctx.desk.clearance(ctx.auth('reviewer'),tasting,a),fail('closure_unproven',409));
  assert.equal(ctx.pool().retiring,1);
  ctx.restart();
  const still=ctx.jobs('edge')[0];
  assert.equal(still.body.phase,'remove');
  assert.throws(()=>ctx.restartJournal('edge').observe(install,'verified',ctx.now),fail('work_superseded',409));
  ctx.observe('border','cleared');
  assert.equal(ctx.state(a).state,'closed');
  assert.equal(ctx.pool().available,1);
  ctx.action(b);
  const reused=ctx.jobs('edge')[0].body;
  assert.equal(reused.address,install.body.address);
  assert.equal(reused.generation,install.body.generation+1);
  assert.equal(ctx.decision(b).reason,'verification_pending');
  assert.equal(ctx.state(a).retirement,'revoke');
});

test('expired grants do not reappear after restart or a wall clock rollback', (t)=>{
  const ctx=setup(t);
  const grant=ctx.active();
  const expires=ctx.state(grant).expiresAt;
  ctx.advance(9_999);
  assert.equal(ctx.decision(grant).decision,'allow');
  assert.equal(ctx.decision(grant).assessedAt,expires-1);
  ctx.advance(1);
  assert.equal(ctx.decision(grant).reason,'expired');
  assert.equal(ctx.state(grant).state,'retiring');
  assert.equal(ctx.jobs('edge')[0].body.issuedAt,expires);
  ctx.advance(-4000);
  ctx.restart();
  assert.equal(ctx.decision(grant).assessedAt,expires);
  assert.equal(ctx.decision(grant).reason,'expired');
  assert.equal(ctx.pool().available,0);
  const signed=ctx.signed(ctx.jobs('edge')[0],{ seq:2, at:expires+1, verdict:'cleared' });
  assert.throws(()=>ctx.submit(signed),fail('observation_time',422));
});

test('rejected calls retain scheduled expiry but do not consume action IDs or install slots', (t)=>{
  const ctx=setup(t);
  const grant=ctx.active();
  const { grant:next }=ctx.request('next');
  ctx.advance(10_000);
  assert.throws(()=>ctx.action(next),fail('pool_full',409));
  ctx.advance(-1);
  ctx.restart();
  assert.equal(ctx.state(grant).state,'retiring');
  assert.equal(ctx.state(next).state,'requested');
  ctx.advance(1);
  ctx.observe('edge','cleared');
  ctx.observe('border','cleared');
  assert.equal(ctx.action(next).repeated,false);
  assert.equal(ctx.state(next).generation,2);
});

test('service scope and request identities do not leak between participants and locations', (t)=>{
  const ctx=setup(t);
  const { grant }=ctx.request('first');
  const replay=ctx.request('first',{ services:['schedule','slides'] });
  assert.deepEqual(replay,{ repeated:true,grant });
  assert.throws(()=>ctx.request('first',{ services:['slides'] }),fail('request_collision',409));
  assert.throws(()=>ctx.request('first',{ requestId:'new' }),fail('terminal_pending',409));
  assert.throws(()=>ctx.request('trial',{ purpose:'assist',duration:6000,services:['schedule'] }),
    fail('duration_denied',422));
  assert.throws(()=>ctx.request('trial',{ services:['management'] }),fail('services_denied',422,{ services:['management'] }));
  assert.throws(()=>ctx.decision(grant,ctx.slides,'partner'),fail('grant_unknown',404));
  assert.throws(()=>ctx.decision(grant,ctx.slides,'visitor'),fail('actor_scope',403));
  assert.throws(()=>ctx.desk.jobs(ctx.auth('kitchen-edge'),tasting),fail('controller_scope',403));
  assert.throws(()=>ctx.desk.act(ctx.auth('organizer'),tasting,grant,'approve',{ requestId:'no' }),fail('actor_scope',403));
  const isolated=ctx.request('first',{},'visitor',kitchen);
  assert.notEqual(isolated.grant,grant);
  ctx.action(isolated.grant,'approve','kitchen-yes',kitchen);
  assert.equal(ctx.pool(kitchen).available,0);
  assert.equal(ctx.pool(tasting).available,1);
});

test('declining a never allocated request releases its terminal identity without creating work', (t)=>{
  const ctx=setup(t);
  const { grant }=ctx.request();
  const decline=ctx.action(grant,'decline');
  assert.equal(decline.state,'closed');
  assert.equal(ctx.state(grant).policy,null);
  assert.equal(ctx.state(grant).retirement,'decline');
  assert.equal(ctx.pool().available,1);
  assert.deepEqual(ctx.jobs('edge'),[]);
  assert.deepEqual(ctx.action(grant,'decline'),{ ...decline,repeated:true });
  assert.throws(()=>ctx.action(grant,'approve','decline-1'),fail('action_collision',409));
  const follow=ctx.request('station',{ requestId:'again' });
  assert.notEqual(follow.grant,grant);
  assert.throws(()=>ctx.desk.clearance(ctx.auth('reviewer'),tasting,grant),fail('closure_unproven',409));
});
