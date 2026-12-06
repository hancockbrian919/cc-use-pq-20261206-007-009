import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ControllerJournal } from '../attest/controller.js';
import { readRegistry } from '../perimeter/registry.js';
import { verifyClearance } from '../query/closure.js';
import { verifyArchive } from '../query/verify.js';
import { bind, disconnect, venueApi } from '../samples/client.js';
import { localVenue, tasting, time } from '../samples/venue.js';
import { createDesk } from '../service/desk.js';
import { serve } from '../service/http.js';

const venue=localVenue();
const folder=await mkdtemp(join(tmpdir(),'venue-admission-'));
const controllers=[];
const site='/v1/locations/'+tasting;
let desk;
let server;
try {
  desk=createDesk({ config:venue.config,issuer:venue.authority.privateKey,
    database:join(folder,'desk.sqlite'),clock:()=>time });
  server=serve(desk);
  const request=venueApi(await bind(server));
  const registry=readRegistry(venue.config);
  const agents=new Map();
  for (const [plane,controller] of registry.locations.get(tasting).controllers) {
    const journal=new ControllerJournal({
      database:join(folder,plane+'.sqlite'),authority:venue.authority.publicKey,controller,
      location:tasting,privateKey:venue.key(controller.id).privateKey,
    });
    agents.set(plane,journal);
    controllers.push(journal);
  }
  async function step(plane, verdict) {
    const auth=venue.auth(tasting+'-'+plane);
    const jobs=await request(site+'/work',auth);
    assert.equal(jobs.status,200);
    const packet=agents.get(plane).observe(jobs.data.jobs[0],verdict,time);
    const result=await request(site+'/observations',auth,packet);
    assert.equal(result.status,201);
  }
  async function enroll(name, who) {
    const result=await request(site+'/grants',venue.auth(who),{
      requestId:name,terminal:name,purpose:'present',services:['slides'],duration:15_000,
    });
    assert.equal(result.status,201);
    return site+'/grants/'+result.data.grant;
  }
  const operator=venue.auth('lead');
  const reviewer=venue.auth('reviewer');
  const subject=venue.auth('presenter');
  const first=await enroll('live-demo','presenter');
  assert.equal((await request(first+'/approve',operator,{ requestId:'ready' })).status,201);
  await step('edge','verified');
  const waiting=await request(first+'/decision',subject,venue.slides);
  assert.equal(waiting.data.reason,'verification_pending');
  await step('border','verified');
  const admitted=await request(first+'/decision',subject,venue.slides);
  assert.equal(admitted.data.decision,'allow');
  const denied=await request(first+'/decision',subject,venue.management);
  assert.equal(denied.data.reason,'destination_denied');
  const saved=await request(first+'/proof',reviewer,venue.slides);
  const evidence=verifyArchive(venue.config,saved.data);
  assert.equal(evidence.grant,admitted.data.grant);

  const next=await enroll('next-exhibitor','partner');
  assert.equal((await request(first+'/revoke',operator,{ requestId:'close' })).status,201);
  await step('edge','cleared');
  const waitingReuse=await request(next+'/approve',operator,{ requestId:'allocate' });
  assert.equal(waitingReuse.data.error,'pool_full');
  await step('border','cleared');
  const cleared=await request(first+'/clearance',reviewer);
  const old=verifyClearance(venue.config,cleared.data);
  assert.equal(old.generation,1);
  assert.equal((await request(next+'/approve',operator,{ requestId:'allocate' })).status,201);
  await step('edge','verified');
  await step('border','verified');
  const newGrant=await request(next+'/decision',venue.auth('partner'),venue.slides);
  assert.equal(newGrant.data.decision,'allow');
  assert.equal(newGrant.data.source,old.address);
  assert.equal(newGrant.data.generation,2);
  assert.equal((await request(first+'/decision',subject,venue.slides)).data.decision,'deny');
  console.log(JSON.stringify({
    initialVerification:waiting.data.reason,
    approvedService:admitted.data.decision,
    unrelatedService:denied.data.reason,
    addressHeldUntilBothClear:waitingReuse.data.error,
    reusedAddress:newGrant.data.source,
    generations:[old.generation,newGrant.data.generation],
  },null,2));
} finally {
  if (server?.listening) await disconnect(server);
  for (const controller of controllers) controller.close();
  desk?.close();
  await rm(folder,{ recursive:true,force:true });
}
