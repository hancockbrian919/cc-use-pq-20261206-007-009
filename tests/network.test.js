import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import test from 'node:test';
import { bind, disconnect, venueApi } from '../samples/client.js';
import { tasting } from '../samples/venue.js';
import { serve } from '../service/http.js';
import { setup } from './support.js';

const loc='/v1/locations/'+tasting;
const path=loc+'/grants';
const input=(terminal)=>({ requestId:terminal,terminal,purpose:'present',services:['slides'],duration:20_000 });

async function start(t,ctx) {
  const errors=[];
  const server=serve(ctx.desk,(error)=>errors.push(error));
  const url=await bind(server);
  t.after(async()=>{
    await disconnect(server);
    assert.deepEqual(errors,[]);
  });
  return { url, call:venueApi(url) };
}

test('competing real requests cannot reserve the same scarce private address',async(t)=>{
  const ctx=setup(t);
  const { call }=await start(t,ctx);
  const requester=ctx.auth('presenter');
  const approver=ctx.auth('lead');
  const one=await call(path,requester,input('one'));
  const two=await call(path,requester,input('two'));
  assert.equal(one.status,201);
  assert.equal(two.status,201);
  const both=await Promise.all([one,two].map(({ data })=>call(path+'/'+data.grant+'/approve',approver,{ requestId:'approve' })));
  assert.deepEqual(both.map(({ status })=>status).sort(),[201,409]);
  assert.equal(both.find(({ status })=>status===409).data.error,'pool_full');
  const pool=await call(loc+'/pool',ctx.auth('organizer'));
  assert.equal(pool.data.installing,1);
  assert.equal(pool.data.pending,1);
  const { grant }=both.find(({ status })=>status===201).data;
  const denied=await call(path+'/'+grant+'/decision',requester,ctx.slides);
  assert.equal(denied.data.reason,'verification_pending');
  const work=await call(loc+'/work',ctx.auth('tasting-edge'));
  assert.equal(work.data.jobs.length,1);
  assert.equal(work.data.jobs[0].body.grant,grant);
});

test('HTTP wire rejects ambiguous or oversize bodies and leaves no allocation or request',async(t)=>{
  const ctx=setup(t);
  const { url,call }=await start(t,ctx);
  const auth=ctx.auth('presenter');
  const post=(body, headers={})=>fetch(url+path,{
    method:'POST',body,headers:{ authorization:auth,'content-type':'application/json',...headers },
  });
  assert.equal((await post('{"x":1,"\\u0078":3}')).status,400);
  assert.equal((await post('a'.repeat(26_000))).status,413);
  assert.equal((await post('{}',{ 'content-encoding':'gzip' })).status,415);
  const options=await fetch(url+path,{ method:'PUT',headers:{ authorization:auth } });
  assert.equal(options.status,405);
  assert.equal(options.headers.get('allow'),'POST, GET');
  const missing=await call(path);
  assert.equal(missing.status,401);
  assert.equal(missing.headers.get('cache-control'),'no-store');
  const empty=await call(path,auth);
  assert.deepEqual(empty.data,{ grants:[],nextCursor:null });
  assert.equal((await call(path+'?after=0&after=1',auth)).status,400);

  for (const name of ['a','b','c']) assert.equal((await call(path,auth,input(name))).status,201);
  await call(path,ctx.auth('partner'),input('partner'));
  const first=await call(path+'?after=0&limit=2',auth);
  assert.deepEqual(first.data.grants.map(({ terminal })=>terminal),['a','b']);
  assert.ok(first.data.nextCursor>0);
  const second=await call(path+'?after='+first.data.nextCursor+'&limit=2',auth);
  assert.deepEqual(second.data.grants.map(({ terminal })=>terminal),['c']);
  assert.equal(second.data.nextCursor,null);
});

async function spawnDesk(ctx) {
  const registry=join(ctx.dir,'registry.json');
  const issuer=join(ctx.dir,'issuer.pem');
  writeFileSync(registry,JSON.stringify(ctx.config));
  writeFileSync(issuer,ctx.authority.privateKey.export({ type:'pkcs8',format:'pem' }),{ mode:0o600 });
  const child=spawn(process.execPath,['service/main.js','--registry',registry,'--issuer',issuer,
    '--database',ctx.path,'--port','0'],{ stdio:['ignore','pipe','pipe'] });
  const exited=once(child,'exit');
  let timer;
  let diagnostic='';
  child.stderr.on('data',(part)=>{ diagnostic+=part; });
  const output=createInterface({ input:child.stdout });
  try {
    const info=await Promise.race([
      once(output,'line').then(([line])=>JSON.parse(line)),
      exited.then(([code])=>{ throw new Error('desk exit '+code+': '+diagnostic); }),
      new Promise((_,reject)=>{ timer=setTimeout(()=>reject(new Error('startup timed out: '+diagnostic)),5000); }),
    ]);
    return { child,exited,call:venueApi('http://127.0.0.1:'+info.port) };
  } catch (error) {
    child.kill('SIGKILL');
    throw error;
  } finally {
    clearTimeout(timer);
    output.close();
  }
}

test('process interruption preserves withdrawal, pending plane cleanup and the signed audit trail',async(t)=>{
  const ctx=setup(t);
  let run=await spawnDesk(ctx);
  t.after(async()=>{
    run.child.kill('SIGKILL');
    await run.exited;
  });
  const request=await run.call(path,ctx.auth('presenter'),input('terminal'));
  const grant=request.data.grant;
  const operation=path+'/'+grant;
  assert.equal((await run.call(operation+'/approve',ctx.auth('lead'),{ requestId:'approve' })).status,201);
  async function observe(plane,verdict) {
    const auth=ctx.auth('tasting-'+plane);
    const got=await run.call(loc+'/work',auth);
    const [packet]=got.data.jobs;
    const statement=ctx.journal(plane).observe(packet,verdict,Date.now());
    return run.call(loc+'/observations',auth,statement);
  }
  assert.equal((await observe('edge','verified')).status,201);
  assert.equal((await observe('border','verified')).status,201);
  assert.equal((await run.call(operation+'/decision',ctx.auth('presenter'),ctx.slides)).data.decision,'allow');
  assert.equal((await run.call(operation+'/revoke',ctx.auth('lead'),{ requestId:'revoke' })).status,201);
  assert.equal((await observe('border','cleared')).status,201);
  run.child.kill('SIGKILL');
  await run.exited;
  run=await spawnDesk(ctx);
  assert.equal((await run.call(operation+'/decision',ctx.auth('presenter'),ctx.slides)).data.decision,'deny');
  assert.equal((await run.call(loc+'/pool',ctx.auth('organizer'))).data.available,0);
  assert.equal((await observe('edge','cleared')).status,201);
  const inquiry=await run.call(operation+'/clearance',ctx.auth('reviewer'));
  assert.equal(inquiry.status,200);
  assert.equal(inquiry.data.body.type,'clearance');
  const audit=await run.call(operation+'/events?limit=100',ctx.auth('reviewer'));
  assert.deepEqual(audit.data.events.slice(-2).map(({ event })=>event),['observed','allocation_released']);
  assert.equal((await run.call(loc+'/pool',ctx.auth('organizer'))).data.available,1);
});

test('targeted controller work discloses only the current phase for its assigned location',async(t)=>{
  const ctx=setup(t);
  const { call }=await start(t,ctx);
  const { grant }=ctx.request();
  const url=loc+'/work/'+grant;
  const controller=ctx.auth('tasting-edge');
  assert.equal((await call(url,controller)).status,404);
  assert.equal((await call(url,ctx.auth('kitchen-edge'))).status,403);
  ctx.action(grant);
  const found=await call(url,controller);
  assert.equal(found.data.command.body.controller,'tasting-edge');
  assert.equal(found.data.phase,'install');
  assert.deepEqual((await call(loc+'/work?after=1&limit=1',controller)).data.jobs,[]);
  const report=await call(loc+'/work?limit=1',controller);
  assert.deepEqual(report.data.jobs,[found.data.command]);
  assert.equal(report.data.nextCursor,null);
  ctx.action(grant,'revoke');
  assert.equal((await call(url,controller)).data.phase,'remove');
  ctx.observe('edge','cleared');
  ctx.observe('border','cleared');
  assert.equal((await call(url,controller)).status,409);
});
