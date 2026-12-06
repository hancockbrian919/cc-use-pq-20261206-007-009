import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { serve } from '../service/http.js';
import { bind, disconnect, venueApi } from '../samples/client.js';
import { tasting, kitchen } from '../samples/venue.js';
import { setup, fail } from './support.js';
import { commandHash, signAlternative, signCustodyReceipt } from '../attest/wire.js';
import { verifyClearance } from '../query/closure.js';
import { DeskStore } from '../ledger/store.js';
import { baselineSchema } from '../ledger/schema.js';
import { readRegistry } from '../perimeter/registry.js';
import { createDesk } from '../service/desk.js';

const site = '/v1/locations/' + tasting;

// Build a signed alternative-clearance statement anchored to the current remove job.
function altPacket(ctx, loc, opts = {}) {
  const {
    grant, plane = 'border', seq = 1, verdict = 'cleared', at = ctx.now,
    inspector = 'warden', detail = '独立值班人现场核实实际隔离', signer = inspector,
  } = opts;
  const commands = ctx.desk.commands(ctx.auth('reviewer'), loc, grant, plane);
  const cmd = commands.remove.body;
  const body = {
    v: 1, location: loc, grant, generation: cmd.generation, plane,
    controller: loc + '-' + plane, inspector, phase: 'remove',
    commandHash: commandHash(cmd), fingerprint: cmd.fingerprint, address: cmd.address,
    seq, at, verdict, method: 'physical-isolation-inspection', detail,
  };
  return signAlternative(ctx.key(signer).privateKey, body);
}

// Allocate, fully verify install on both planes, revoke and clear only the edge side.
function oneSidedLegacy(ctx, name = 'legacy', loc = tasting) {
  const { grant } = ctx.request(name, { duration: 60_000 }, 'presenter', loc);
  ctx.action(grant, 'approve', 'approve-' + name, loc);
  ctx.observe('edge', 'verified', loc);
  ctx.observe('border', 'verified', loc);
  ctx.action(grant, 'revoke', 'revoke-' + name, loc);
  ctx.observe('edge', 'cleared', loc);
  return grant;
}

function allocateOnly(ctx, name, loc = tasting) {
  const { grant } = ctx.request(name, { duration: 60_000 }, 'presenter', loc);
  ctx.action(grant, 'approve', 'approve-' + name, loc);
  return grant;
}

test('loss-of-contact declaration is exactly scoped and alternative evidence is gated by it', (t) => {
  const ctx = setup(t);
  const g = oneSidedLegacy(ctx);

  const out = ctx.desk.outage(ctx.auth('organizer'), tasting, {
    requestId: 'out-1', grant: g, plane: 'border', reason: '机房撤下后控制器无法联机',
  });
  assert.equal(out.repeated, false);
  assert.deepEqual(out.outage, {
    id: out.outage.id, location: tasting, grant: g, slot: 1, generation: 1,
    address: '10.42.0.1', plane: 'border', controller: 'tasting-border',
    reason: '机房撤下后控制器无法联机', actor: 'organizer', at: ctx.now,
  });

  // Exact retry is idempotent; same scope with a new request is a conflict.
  const retry = ctx.desk.outage(ctx.auth('organizer'), tasting, {
    requestId: 'out-1', grant: g, plane: 'border', reason: '机房撤下后控制器无法联机',
  });
  assert.equal(retry.repeated, true);
  assert.equal(retry.outage.id, out.outage.id);
  assert.throws(() => ctx.desk.outage(ctx.auth('organizer'), tasting, {
    requestId: 'out-2', grant: g, plane: 'border', reason: '重复',
  }), fail('outage_exists', 409));

  // Kitchen has a one-sided edge clearance but NO outage: alternative evidence is rejected.
  const kg = oneSidedLegacy(ctx, 'kitchen-old', kitchen);
  const packet = altPacket(ctx, kitchen, { grant: kg });
  assert.throws(() => ctx.desk.altEvidence(ctx.auth('warden'), kitchen,
    { requestId: 'alt-k', packet }), fail('outage_required', 409));

  // Role boundary: participants cannot submit alternative evidence.
  const validPacket = altPacket(ctx, tasting, { grant: g });
  assert.throws(() => ctx.desk.altEvidence(ctx.auth('presenter'), tasting,
    { requestId: 'alt-p', packet: validPacket }),
  fail('actor_scope', 403));

  // The grant-scoped POST /grants/G/alternative alias accepts the same evidence.
  const viaGrant = ctx.desk.altEvidenceForGrant(ctx.auth('warden'), tasting, g,
    { requestId: 'alt-grant-alias', packet: validPacket });
  assert.equal(viaGrant.repeated, false);
  assert.equal(viaGrant.evidence.grant, g);
  assert.throws(() => ctx.desk.altEvidenceForGrant(ctx.auth('warden'), tasting, 'some-other-grant',
    { requestId: 'alt-grant-mismatch', packet: validPacket }), fail('grant_unknown', 404));

  // A statement signed by the original controller key cannot impersonate the verifier.
  const forged = altPacket(ctx, tasting, { grant: g, signer: 'tasting-border' });
  assert.throws(() => ctx.desk.altEvidence(ctx.auth('warden'), tasting,
    { requestId: 'alt-forge', packet: forged }), fail('signature_invalid', 401));

  // A correctly signed statement that names the wrong legacy command hash is rejected.
  const wrongHashBody = { ...altPacket(ctx, tasting, { grant: g }).body,
    commandHash: '0'.repeat(64) };
  const mismatch = signAlternative(ctx.key('warden').privateKey, wrongHashBody);
  assert.throws(() => ctx.desk.altEvidence(ctx.auth('warden'), tasting,
    { requestId: 'alt-bad-hash', packet: mismatch }), fail('command_mismatch', 409));
});

test('accepted alternative clearance closes the grant on mixed evidence and verifies offline', (t) => {
  const ctx = setup(t);
  const g = oneSidedLegacy(ctx);
  ctx.desk.outage(ctx.auth('organizer'), tasting,
    { requestId: 'out-1', grant: g, plane: 'border', reason: 'offline' });

  ctx.advance(5_000);
  const residual = altPacket(ctx, tasting, { grant: g, seq: 1, verdict: 'residual', at: ctx.now,
    detail: '仍有残留规则' });
  const submitted = ctx.desk.altEvidence(ctx.auth('warden'), tasting,
    { requestId: 'alt-1', packet: residual });
  assert.equal(submitted.evidence.verdict, 'residual');
  assert.equal(submitted.evidence.accepted, false);

  // Only the approver post may accept; the verifier and other roles are refused.
  assert.throws(() => ctx.desk.acceptAlternative(ctx.auth('warden'), tasting, g,
    { requestId: 'acc-bad', evidenceId: submitted.evidence.id }), fail('actor_scope', 403));
  assert.throws(() => ctx.desk.acceptAlternative(ctx.auth('organizer'), tasting, g,
    { requestId: 'acc-bad', evidenceId: submitted.evidence.id }), fail('actor_scope', 403));
  assert.throws(() => ctx.desk.acceptAlternative(ctx.auth('reviewer'), tasting, g,
    { requestId: 'acc-bad', evidenceId: submitted.evidence.id }), fail('actor_scope', 403));

  const accepted1 = ctx.desk.acceptAlternative(ctx.auth('lead'), tasting, g,
    { requestId: 'acc-1', evidenceId: submitted.evidence.id });
  assert.equal(accepted1.released, false);
  assert.equal(accepted1.state, 'retiring');
  assert.throws(() => ctx.desk.clearance(ctx.auth('reviewer'), tasting, g),
    fail('closure_unproven', 409));

  // Acceptance idempotency and double acceptance.
  const retry = ctx.desk.acceptAlternative(ctx.auth('lead'), tasting, g,
    { requestId: 'acc-1', evidenceId: submitted.evidence.id });
  assert.equal(retry.repeated, true);
  assert.throws(() => ctx.desk.acceptAlternative(ctx.auth('lead'), tasting, g,
    { requestId: 'acc-2', evidenceId: submitted.evidence.id }),
  fail('evidence_already_accepted', 409));

  ctx.advance(2_000);
  const cleared = altPacket(ctx, tasting, { grant: g, seq: 2, verdict: 'cleared', at: ctx.now,
    detail: '实际隔离完成' });
  const submitted2 = ctx.desk.altEvidence(ctx.auth('warden'), tasting,
    { requestId: 'alt-2', packet: cleared });
  const accepted2 = ctx.desk.acceptAlternative(ctx.auth('lead'), tasting, g,
    { requestId: 'acc-3', evidenceId: submitted2.evidence.id });
  assert.equal(accepted2.released, true);
  assert.equal(accepted2.state, 'closed');

  const certificate = ctx.desk.clearance(ctx.auth('reviewer'), tasting, g);
  const verified = verifyClearance(ctx.config, certificate);
  assert.equal(verified.grant, g);
  assert.equal(verified.generation, 1);
  assert.equal(verified.address, '10.42.0.1');
  assert.deepEqual(verified.evidence.map((item) => item.kind), ['controller', 'alternative']);
  assert.equal(verified.evidence[0].controller, 'tasting-edge');
  assert.equal(verified.evidence[1].controller, 'tasting-border');
  assert.equal(verified.evidence[1].inspector, 'warden');
  assert.equal(ctx.pool().available, 1);

  // The alternative trail is readable by the auditor with pagination cursor.
  const trail = ctx.desk.alternativeTrail(ctx.auth('reviewer'), tasting, g, 0, 1);
  assert.equal(trail.records.length, 1);
  assert.equal(trail.records[0].verdict, 'residual');
  assert.ok(trail.nextCursor > 0);
});

test('custody requires current verified edge isolation, qualifies the custodian and is not clearance', (t) => {
  const ctx = setup(t);
  const g = allocateOnly(ctx, 'custody');
  ctx.observe('edge', 'verified');
  ctx.observe('border', 'verified');
  ctx.action(g, 'revoke', 'rev-custody');

  // No verified access isolation on the remove phase yet.
  assert.throws(() => ctx.desk.custody(ctx.auth('organizer'), tasting, {
    requestId: 'c-0', grant: g, custodian: 'warden', reason: '先托管',
  }), fail('custody_without_verified_isolation', 409));

  ctx.observe('edge', 'cleared');
  const custody = ctx.desk.custody(ctx.auth('organizer'), tasting, {
    requestId: 'c-1', grant: g, custodian: 'warden', reason: '封存原接入端口',
  });
  assert.equal(custody.custody.status, 'held');
  assert.equal(custody.custody.custodian, 'warden');
  assert.equal(custody.custody.address, '10.42.0.1');

  // Same request retries; a second custody for the same generation conflicts.
  const retry = ctx.desk.custody(ctx.auth('organizer'), tasting, {
    requestId: 'c-1', grant: g, custodian: 'warden', reason: '封存原接入端口',
  });
  assert.equal(retry.repeated, true);
  assert.throws(() => ctx.desk.custody(ctx.auth('organizer'), tasting, {
    requestId: 'c-2', grant: g, custodian: 'warden', reason: '再次托管',
  }), fail('custody_exists', 409));

  // Kitchen generation used for custodian-qualification and receipt-scope checks.
  const kg = oneSidedLegacy(ctx, 'receipt-k', kitchen);
  assert.throws(() => ctx.desk.custody(ctx.auth('organizer'), kitchen, {
    requestId: 'c-k-lead', grant: kg, custodian: 'lead', reason: '不合格托管人',
  }), fail('custodian_not_qualified', 403));

  const badReceipt = signCustodyReceipt(ctx.key('warden').privateKey, {
    v: 1, location: kitchen, grant: kg, slot: 1, generation: 99, address: '10.42.1.1',
    custodian: 'warden', at: ctx.now, action: 'handover', note: 'scope mismatch',
  });
  assert.throws(() => ctx.desk.custody(ctx.auth('organizer'), kitchen, {
    requestId: 'c-k-bad', grant: kg, custodian: 'warden', reason: 'r', receipt: badReceipt,
  }), fail('custody_receipt_scope', 409));

  // A valid signed custody receipt is accepted and stored on the record.
  const goodReceipt = signCustodyReceipt(ctx.key('warden').privateKey, {
    v: 1, location: kitchen, grant: kg, slot: 1, generation: 1, address: '10.42.1.1',
    custodian: 'warden', at: ctx.now, action: 'handover', note: '移交托管',
  });
  const kc = ctx.desk.custody(ctx.auth('organizer'), kitchen, {
    requestId: 'c-k-good', grant: kg, custodian: 'warden', reason: '封存厨房原端口',
    receipt: goodReceipt,
  });
  assert.equal(kc.custody.status, 'held');
  assert.ok(kc.custody.receipt?.signature);

  // Custody alone never closes the tasting grant and a waiting request cannot take the slot.
  assert.equal(ctx.state(g).state, 'retiring');
  assert.throws(() => ctx.desk.clearance(ctx.auth('reviewer'), tasting, g),
    fail('closure_unproven', 409));
  const { grant: next } = ctx.request('custody-waiter', { duration: 60_000 }, 'partner');
  assert.throws(() => ctx.action(next, 'approve', 'app-custody'), fail('pool_full', 409));
  const pool = ctx.pool();
  assert.equal(pool.available, 0);
  assert.equal(pool.allocations.find((a) => a.grant === g).custody?.status, 'held');
});

test('a configuration change after the surviving clearance invalidates it until fresh evidence', (t) => {
  const ctx = setup(t);
  const g = oneSidedLegacy(ctx, 'config-legacy');
  ctx.desk.outage(ctx.auth('organizer'), tasting,
    { requestId: 'out-cfg', grant: g, plane: 'border', reason: 'lost' });

  ctx.advance(20_000);
  const residual = altPacket(ctx, tasting, { grant: g, seq: 1, verdict: 'residual', at: ctx.now });
  const e1 = ctx.desk.altEvidence(ctx.auth('warden'), tasting, { requestId: 'a1', packet: residual });
  ctx.desk.acceptAlternative(ctx.auth('lead'), tasting, g,
    { requestId: 'ac1', evidenceId: e1.evidence.id });

  ctx.advance(5_000);
  ctx.desk.configChange(ctx.auth('organizer'), tasting, g, {
    requestId: 'cfg-1', plane: 'edge', kind: 'alternative-remediation',
    detail: '托管围栏改写了接入端口配置',
  });
  const edgeProgress = ctx.pool().allocations[0].controllers.find((c) => c.plane === 'edge');
  assert.equal(edgeProgress.next, 'reverify_configuration');
  assert.equal(edgeProgress.stale, true);
  assert.equal(edgeProgress.staleReason, 'configuration_changed_after_evidence');
  assert.throws(() => ctx.desk.clearance(ctx.auth('reviewer'), tasting, g),
    fail('closure_unproven', 409));

  ctx.advance(2_000);
  const cleared = altPacket(ctx, tasting, { grant: g, seq: 2, verdict: 'cleared', at: ctx.now });
  const e2 = ctx.desk.altEvidence(ctx.auth('warden'), tasting, { requestId: 'a2', packet: cleared });
  const accepted = ctx.desk.acceptAlternative(ctx.auth('lead'), tasting, g,
    { requestId: 'ac2', evidenceId: e2.evidence.id });
  assert.equal(accepted.released, false);
  assert.equal(ctx.state(g).state, 'retiring');

  // The still-online edge controller re-inspects the same legacy removal instruction.
  ctx.advance(2_000);
  const remove = ctx.desk.commands(ctx.auth('reviewer'), tasting, g, 'edge').remove;
  const reconfirm = ctx.journal('edge').observe(remove, 'cleared', ctx.now);
  const report = ctx.submit(reconfirm, 'edge');
  assert.equal(report.sequence, 3);
  assert.equal(ctx.state(g).state, 'closed');

  // Reallocation proceeds to generation 2 with brand-new install evidence.
  const { grant: next } = ctx.request('config-next', { duration: 60_000 }, 'partner');
  ctx.action(next, 'approve', 'approve-config-next');
  assert.equal(ctx.state(next).generation, 2);
  ctx.observe('edge', 'verified');
  ctx.observe('border', 'verified');
  const decision = ctx.decision(next, ctx.slides, 'partner');
  assert.equal(decision.decision, 'allow');
  assert.equal(decision.generation, 2);
  assert.equal(decision.source, '10.42.0.1');
});

test('late original report is adjudicated against the new generation and the in-time lane still works', (t) => {
  const ctx = setup(t);

  // Branch A: alternative path closed generation 1 and generation 2 is installing.
  const g = oneSidedLegacy(ctx, 'late-legacy');
  ctx.desk.outage(ctx.auth('organizer'), tasting,
    { requestId: 'out-late', grant: g, plane: 'border', reason: 'offline' });
  ctx.advance(10_000);
  const alt = altPacket(ctx, tasting, { grant: g, seq: 1, verdict: 'cleared', at: ctx.now });
  const e = ctx.desk.altEvidence(ctx.auth('warden'), tasting, { requestId: 'alt-late', packet: alt });
  const closed = ctx.desk.acceptAlternative(ctx.auth('lead'), tasting, g,
    { requestId: 'acc-late', evidenceId: e.evidence.id });
  assert.equal(closed.released, true);

  const { grant: next } = ctx.request('late-next', { duration: 60_000 }, 'partner');
  ctx.action(next, 'approve', 'approve-late-next');

  // The original border device reconnects and flushes its genuine generation-1 report.
  const remove = ctx.desk.commands(ctx.auth('reviewer'), tasting, g, 'border').remove;
  const latePacket = ctx.journal('border').observe(remove, 'cleared', ctx.now);
  assert.throws(() => ctx.submit(latePacket, 'border'), fail('phase_ended', 409));

  const adj = ctx.desk.lateReport(ctx.auth('organizer'), tasting,
    { requestId: 'late-adj-1', packet: latePacket });
  const verdict = adj.lateReport.adjudication;
  assert.equal(verdict.report.commandHashMatches, true);
  assert.equal(verdict.report.generation, 1);
  assert.equal(verdict.route, 'historical_record');
  assert.equal(verdict.participatesInNewGenerationRelease, false);
  assert.equal(verdict.currentOccupant.grant, next);
  assert.equal(verdict.currentOccupant.generation, 2);
  assert.ok(verdict.reasons.includes('address_generation_superseded'));

  // The late digest must not appear in generation 2's release evidence.
  ctx.observe('edge', 'verified');
  ctx.observe('border', 'verified');
  const decision = ctx.decision(next, ctx.slides, 'partner');
  assert.equal(decision.decision, 'allow');
  assert.equal(decision.generation, 2);
  assert.ok(!JSON.stringify(decision.evidence).includes(verdict.report.digest));

  // Branch B (kitchen, independent slot): a real report arriving while its own phase is
  // open is adjudicated as ingestible and then closes the grant through the original lane.
  const gk = oneSidedLegacy(ctx, 'intime-legacy', kitchen);
  ctx.advance(1_000);
  const removeK = ctx.desk.commands(ctx.auth('reviewer'), kitchen, gk, 'border').remove;
  const timely = ctx.journal('border', kitchen).observe(removeK, 'cleared', ctx.now);
  const adj2 = ctx.desk.lateReport(ctx.auth('reviewer'), kitchen,
    { requestId: 'late-adj-2', packet: timely });
  assert.equal(adj2.lateReport.adjudication.route, 'observation_intake');
  assert.equal(adj2.lateReport.adjudication.participatesInCurrentGeneration, true);
  const accepted = ctx.submit(timely, 'border', kitchen);
  assert.equal(accepted.sequence, 2);
  assert.equal(ctx.state(gk, kitchen).state, 'closed');
});

test('v1 ledger migrates to the alternative workflow schema and keeps the registry binding', (t) => {
  const ctx = setup(t);
  const path = join(ctx.dir, 'legacy-v1.sqlite');
  const db = new DatabaseSync(path);
  db.exec(baselineSchema);
  const fingerprint = readRegistry(ctx.config).fingerprint;
  db.prepare('INSERT INTO controller_state VALUES(1,?,0)').run(fingerprint);
  db.exec('PRAGMA user_version=1');
  db.close();

  const ledger = new DeskStore(path, fingerprint);
  t.after(() => ledger.close());
  assert.equal(ledger.pendingCount(tasting), 0);

  const probe = new DatabaseSync(path);
  try {
    assert.equal(probe.prepare('PRAGMA user_version').get().user_version, 2);
    assert.ok(probe.prepare("SELECT name FROM sqlite_schema WHERE name='outages'").get());
    assert.ok(probe.prepare("SELECT name FROM sqlite_schema WHERE name='custodies'").get());
    assert.ok(probe.prepare("SELECT name FROM sqlite_schema WHERE name='alt_evidence'").get());
    assert.ok(probe.prepare("SELECT name FROM sqlite_schema WHERE name='late_reports'").get());
  } finally {
    probe.close();
  }

  // Reopening the migrated ledger with the same trusted registry is accepted.
  const reopened = new DeskStore(path, fingerprint);
  reopened.close();
});

test('registry without verifier principals stays valid; verifiers require independent keys', (t) => {
  const ctx = setup(t);
  const legacy = structuredClone(ctx.config);
  legacy.principals = legacy.principals.filter((principal) => principal.id !== 'warden');
  const reg = readRegistry(legacy);
  assert.equal(reg.principalById.has('warden'), false);
  const desk2 = createDesk({ config: legacy, database: join(ctx.dir, 'legacy-reg.sqlite'),
    issuer: ctx.authority.privateKey, clock: () => ctx.now });
  t.after(() => desk2.close());
  assert.equal(desk2.pool(ctx.auth('organizer'), tasting).capacity, 1);

  const missingKey = structuredClone(ctx.config);
  missingKey.principals.push({ id: 'badver', role: 'verifier', locations: [tasting],
    tokenHash: 'a'.repeat(64) });
  assert.throws(() => readRegistry(missingKey), /independent Ed25519 signing key/);

  const sharedKey = structuredClone(ctx.config);
  sharedKey.principals.push({ id: 'sharedver', role: 'verifier', locations: [tasting],
    tokenHash: 'b'.repeat(64), key: sharedKey.issuer });
  assert.throws(() => readRegistry(sharedKey), /duplicate signing key/);

  // The extended fixture config round-trips through JSON file loading.
  const configPath = join(ctx.dir, 'registry-extended.json');
  writeFileSync(configPath, JSON.stringify(ctx.config));
  const reloaded = readRegistry(JSON.parse(readFileSync(configPath, 'utf8')));
  assert.equal(reloaded.principalById.get('warden').role, 'verifier');
});

test('new workflow routes enforce authentication and the HTTP write/status conventions', async (t) => {
  const ctx = setup(t);
  const server = serve(ctx.desk, () => {});
  const url = await bind(server);
  t.after(async () => { await disconnect(server); });
  const call = venueApi(url);
  const outagePath = site + '/control-outages';

  assert.equal((await call(outagePath)).status, 401);
  const g = oneSidedLegacy(ctx, 'http-legacy');
  const noRole = await call(site + '/alt-evidence', ctx.auth('presenter'),
    { requestId: 'http-alt', packet: {} });
  assert.equal(noRole.status, 403);

  const opened = await call(site + '/grants', ctx.auth('partner'), {
    requestId: 'http-next-req', terminal: 'http-next', purpose: 'present',
    services: ['slides'], duration: 60_000,
  });
  assert.equal(opened.status, 201);
  const next = opened.data.grant;

  const outage = await call(outagePath, ctx.auth('organizer'), {
    requestId: 'http-out', grant: g, plane: 'border', reason: 'http 演练失联',
  });
  assert.equal(outage.status, 201);
  assert.equal(outage.data.outage.generation, 1);
  const outageRetry = await call(outagePath, ctx.auth('organizer'), {
    requestId: 'http-out', grant: g, plane: 'border', reason: 'http 演练失联',
  });
  assert.equal(outageRetry.status, 200);
  const outageList = await call(outagePath + '?limit=10', ctx.auth('reviewer'));
  assert.equal(outageList.status, 200);
  assert.ok(outageList.data.outages.some((o) => o.grant === g));
  const outageAlias = await call(site + '/outages?limit=10', ctx.auth('reviewer'));
  assert.equal(outageAlias.status, 200);
  assert.ok(outageAlias.data.outages.some((o) => o.grant === g));

  const packet = altPacket(ctx, tasting, { grant: g });
  const submitted = await call(site + '/alt-evidence', ctx.auth('warden'),
    { requestId: 'http-alt-1', packet });
  assert.equal(submitted.status, 201, JSON.stringify(submitted.data));
  const accepted = await call(`${site}/grants/${g}/alternative/accept`, ctx.auth('lead'),
    { requestId: 'http-acc', evidenceId: submitted.data.evidence.id });
  assert.equal(accepted.status, 201, JSON.stringify(accepted.data));
  assert.equal(accepted.data.released, true);

  const approveNext = await call(`${site}/grants/${next}/approve`, ctx.auth('lead'),
    { requestId: 'http-approve-next' });
  assert.equal(approveNext.status, 201);
  assert.equal(approveNext.data.state, 'installing');

  const lateList = await call(site + '/late-reports', ctx.auth('reviewer'));
  assert.equal(lateList.status, 200);
  const lateAlias = await call(site + '/late-report', ctx.auth('reviewer'));
  assert.equal(lateAlias.status, 200);
});
