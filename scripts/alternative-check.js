// 控制侧失联后的替代核查 —— 值班员端到端演练。
//
// 完整时间线（确定性时钟，全部走真实环回 HTTP 与项目内签名/账本）：
//   1. 原活动 g1 在 10.42.0.1（槽位 1，代次 1）完成双侧安装验证后被撤销；
//   2. 接入侧 edge 签出 cleared，边界侧 border 控制器随机房撤下失联，清退只有一侧签名；
//   3. 值班员登记失联，精确到 地址/槽位/代次/安全侧面/控制器身份；
//   4. 把原接入端口移交独立资格值班人 warden 托管（带签名托管回执），此时 edge 已验证隔离仍有效；
//   5. 托管期间随机到来的新请求逐一申请审批，全部无法使用原槽（pool_full）；下一场活动 g2 正常立项；
//   6. warden 提交替代核查：先 residual（局部证据），补证后 cleared，证据锚定原 border 移除指令哈希与策略指纹；
//   7. 替代处置改写了 edge 侧依赖的端口配置 → 旧 edge 清退证据被判定不能代表当前结果；
//      edge 控制器重新现场核实并补签，两侧残余证据齐备，g1 才正式关闭并导出混合清退证书（可离线核验）；
//   8. g2 重新分配到同一地址代次 2；
//   9. 原 border 设备恢复联机，送来真实的 g1 代次旧清退报告：直报 /observations 被阶段围栏拒绝，
//      经 /late-reports 裁定为历史证据，不能参与代次 2 的放行；
//  10. 恢复的 border 与仍在线的 edge 为 g2 代次 2 重新签安装验证，新准入放行。
//
// 运行：npm run alternative
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { ControllerJournal } from '../attest/controller.js';
import { commandHash, signAlternative, signCustodyReceipt } from '../attest/wire.js';
import { verifyClearance } from '../query/closure.js';
import { bind, disconnect, venueApi } from '../samples/client.js';
import { localVenue, tasting, time as BASE_TIME } from '../samples/venue.js';
import { createDesk } from '../service/desk.js';
import { serve } from '../service/http.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const venue = localVenue();
const folder = await mkdtemp(join(tmpdir(), 'venue-alt-check-'));
const site = '/v1/locations/' + tasting;
const auth = (id) => venue.auth(id);

let offset = 0;
const now = () => BASE_TIME + offset;
const setAt = (ms) => { offset = ms; };
const at = (ms) => BASE_TIME + ms;

const checks = [];
function check(id, title, condition, detail = null) {
  assert.ok(condition, `${id} ${title}`);
  checks.push({ id, title, ok: true, detail });
  console.error(`  ✓ ${id} ${title}`);
}

let desk;
let server;
const journals = new Map();
try {
  desk = createDesk({ config: venue.config, issuer: venue.authority.privateKey,
    database: join(folder, 'desk.sqlite'), clock: now });
  server = serve(desk);
  const origin = await bind(server);
  const request = venueApi(origin);

  const { readRegistry } = await import('../perimeter/registry.js');
  const registry = readRegistry(venue.config);
  for (const plane of ['edge', 'border']) {
    journals.set(plane, new ControllerJournal({
      database: join(folder, plane + '.sqlite'), authority: venue.authority.publicKey,
      controller: registry.locations.get(tasting).controllers.get(plane),
      location: tasting, privateKey: venue.key(tasting + '-' + plane).privateKey,
    }));
  }

  async function post(path, who, body) {
    const res = await request(path, auth(who), body);
    return res;
  }
  async function controllerReport(plane, commandPacket, verdict, timeMs) {
    const packet = journals.get(plane).observe(commandPacket, verdict, at(timeMs));
    const res = await post(site + '/observations', tasting + '-' + plane, packet);
    assert.equal(res.status, 201, JSON.stringify(res.data));
    return res.data;
  }

  // ---- 1. 原活动 g1：代次 1，双侧安装验证后正常放行 ------------------------------------
  console.error('阶段 1：原活动 g1 代次 1 建立并双侧验证');
  setAt(0);
  const g1Open = await post(site + '/grants', 'presenter', {
    requestId: 'g1-req', terminal: 'main-stage', purpose: 'present', services: ['slides'], duration: 60_000,
  });
  assert.equal(g1Open.status, 201, JSON.stringify(g1Open.data));
  const g1 = g1Open.data.grant;

  setAt(1_000);
  const g1Approve = await post(`${site}/grants/${g1}/approve`, 'lead', { requestId: 'approve-g1' });
  assert.equal(g1Approve.status, 201, JSON.stringify(g1Approve.data));
  assert.equal(g1Approve.data.state, 'installing');

  const edgeInstall = (await request(`${site}/work/${g1}`, auth(tasting + '-edge'))).data.command;
  const borderInstall = (await request(`${site}/work/${g1}`, auth(tasting + '-border'))).data.command;
  check('g1-scope', '原分配明确为 10.42.0.1 槽位 1 代次 1',
    edgeInstall.body.address === '10.42.0.1' && edgeInstall.body.generation === 1 &&
    borderInstall.body.fingerprint === edgeInstall.body.fingerprint,
    { address: edgeInstall.body.address, slot: 1, generation: 1 });

  setAt(2_000);
  await controllerReport('edge', edgeInstall, 'verified', 2_000);
  setAt(3_000);
  await controllerReport('border', borderInstall, 'verified', 3_000);
  setAt(4_000);
  const g1Decision = await request(`${site}/grants/${g1}/decision`, auth('presenter'), venue.slides);
  check('g1-admitted', '原活动双侧证据齐备时放行', g1Decision.data.decision === 'allow' &&
    g1Decision.data.generation === 1, { reason: g1Decision.data.reason });

  // ---- 2. 撤销清退：只有 edge 一侧签名，border 控制器失联 --------------------------------
  console.error('阶段 2：撤销 g1；edge 清退签名到达，border 随机房撤下失联');
  setAt(10_000);
  const revoke = await post(`${site}/grants/${g1}/revoke`, 'lead', { requestId: 'revoke-g1' });
  assert.equal(revoke.status, 201, JSON.stringify(revoke.data));

  setAt(10_500);
  const g1Commands = {};
  for (const plane of ['edge', 'border']) {
    const res = await request(`${site}/grants/${g1}/commands/${plane}`, auth('reviewer'));
    assert.equal(res.status, 200, JSON.stringify(res.data));
    g1Commands[plane] = res.data;
  }
  const g1RemoveEdge = g1Commands.edge.remove;
  const g1RemoveBorder = g1Commands.border.remove;

  setAt(11_000);
  const edgeCleared = await controllerReport('edge', g1RemoveEdge, 'cleared', 11_000);
  check('one-sided-signature', '清退只收到接入侧 edge 的 cleared 签名，border 仍待证',
    edgeCleared.sequence === 2, { edgeSequence: edgeCleared.sequence });
  const poolAfterOneSide = await request(site + '/pool', auth('organizer'));
  const g1Pool = poolAfterOneSide.data.allocations.find((a) => a.grant === g1);
  check('pool-one-sided', '队列把 border 标为 verify_removal，原槽仍被占用',
    g1Pool.state === 'retiring' &&
    g1Pool.controllers.find((c) => c.plane === 'edge').next === 'none' &&
    g1Pool.controllers.find((c) => c.plane === 'border').next === 'verify_removal' &&
    poolAfterOneSide.data.available === 0,
    g1Pool.controllers);

  // ---- 3. 登记失联：精确到地址代次与安全侧面 ---------------------------------------------
  console.error('阶段 3：值班员登记控制侧失联（地址代次 + 安全侧面）');
  setAt(20_000);
  const outageRes = await post(site + '/control-outages', 'organizer', {
    requestId: 'outage-border-g1', grant: g1, plane: 'border',
    reason: '边界控制器随机房撤下，无法联机',
  });
  assert.equal(outageRes.status, 201, JSON.stringify(outageRes.data));
  const outage = outageRes.data.outage;
  check('loss-scope', '失联记录明确是 10.42.0.1 代次 1 的 border 侧面及原控制器身份',
    outage.location === tasting && outage.address === '10.42.0.1' && outage.slot === 1 &&
    outage.generation === 1 && outage.plane === 'border' && outage.controller === 'tasting-border',
    outage);
  const outageRetry = await post(site + '/control-outages', 'organizer', {
    requestId: 'outage-border-g1', grant: g1, plane: 'border', reason: 'x',
  });
  check('loss-idempotent', '同一失联登记精确重试返回 200 且不重复建档', outageRetry.status === 200 &&
    outageRetry.data.outage?.id === outage.id, outageRetry);
  const outageDup = await post(site + '/control-outages', 'organizer', {
    requestId: 'outage-border-g1-again', grant: g1, plane: 'border', reason: '重复登记',
  });
  check('loss-duplicate-rejected', '同一代次同一侧面的第二条失联登记被拒绝',
    outageDup.status === 409 && outageDup.data.error === 'outage_exists', outageDup.data);

  // ---- 4. 托管原接入端口给独立资格值班人 warden（带签名回执） ------------------------------
  console.error('阶段 4：在 edge 已验证隔离仍成立时，把原端口移交 warden 托管');
  setAt(21_000);
  const custodyBody = {
    v: 1, location: tasting, grant: g1, slot: 1, generation: 1, address: '10.42.0.1',
    custodian: 'warden', at: at(21_000), action: 'handover',
    note: '原接入端口移交隔离值班人托管，防止旧配置再次生效',
  };
  const custodyReceipt = signCustodyReceipt(venue.key('warden').privateKey, custodyBody);
  const custodyRes = await post(site + '/custodies', 'organizer', {
    requestId: 'custody-g1', grant: g1, custodian: 'warden',
    reason: 'border 侧失联期间先保住已验证的接入隔离并封存原端口', receipt: custodyReceipt,
  });
  assert.equal(custodyRes.status, 201, JSON.stringify(custodyRes.data));
  const custody = custodyRes.data.custody;
  check('custody-held', '原端口托管完成：状态 held、托管人 warden、回执经独立密钥签名',
    custody.status === 'held' && custody.custodian === 'warden' && custody.address === '10.42.0.1' &&
    custody.receipt?.signature, { custodian: custody.custodian, status: custody.status });
  const custodyNoClear = await request(`${site}/grants/${g1}/clearance`, auth('reviewer'));
  check('custody-not-clearance', '托管不代替清退：两侧残余证据未齐时清退证书仍被拒绝',
    custodyNoClear.status === 409 && custodyNoClear.data.error === 'closure_unproven', custodyNoClear.data);

  // ---- 5. 托管期间随机到来的新请求确实无法使用原槽；下一场活动立项 --------------------------
  console.error('阶段 5：托管期间随机新请求冲击原槽，全部被池容量拒绝；g2 新准入立项');
  const randomResults = [];
  for (let i = 0; i < 5; i++) {
    setAt(22_000 + i * 1_000);
    const who = i % 2 === 0 ? 'presenter' : 'partner';
    const open = await post(site + '/grants', who, {
      requestId: `random-req-${i}`, terminal: `random-terminal-${i}-${Date.now()}`,
      purpose: 'present', services: ['slides'], duration: 60_000,
    });
    assert.equal(open.status, 201, JSON.stringify(open.data));
    const randomGrant = open.data.grant;
    const approve = await post(`${site}/grants/${randomGrant}/approve`, 'lead',
      { requestId: `random-approve-${i}` });
    randomResults.push({ i, status: approve.status, error: approve.data.error });
    assert.equal(approve.status, 409, JSON.stringify(approve.data));
    assert.equal(approve.data.error, 'pool_full');
    const inspected = await request(`${site}/grants/${randomGrant}`, auth(who));
    assert.equal(inspected.data.state, 'requested');
    assert.equal(inspected.data.policy, null);
  }
  check('random-requests-blocked', '5 个随机新请求的审批全部 pool_full，均未获得原槽',
    randomResults.every((r) => r.status === 409 && r.error === 'pool_full'), randomResults);

  setAt(31_000);
  const g2Open = await post(site + '/grants', 'partner', {
    requestId: 'next-event-req', terminal: 'next-stage', purpose: 'present',
    services: ['slides'], duration: 60_000,
  });
  assert.equal(g2Open.status, 201, JSON.stringify(g2Open.data));
  const g2 = g2Open.data.grant;
  const poolCustody = await request(site + '/pool', auth('organizer'));
  const g1PoolNow = poolCustody.data.allocations.find((a) => a.grant === g1);
  check('slot-still-isolated', '托管期结束时原地址仍挂在 g1 代次 1 的清退记录下且处于托管',
    poolCustody.data.available === 0 && g1PoolNow.slot === 1 && g1PoolNow.generation === 1 &&
    g1PoolNow.custody?.status === 'held' && poolCustody.data.pending === 6,
    { available: poolCustody.data.available, pending: poolCustody.data.pending });
  check('new-admission-opened', '下一场活动 g2 已在准入台实际立项等待分配', Boolean(g2));

  // ---- 6. 替代核查：先局部 residual，补证后 cleared，覆盖锚定原指令与原指纹 ------------------
  console.error('阶段 6：warden 提交 border 侧替代核查（residual → cleared）');
  function altPacket(seq, verdict, timeMs, detail) {
    const cmd = g1RemoveBorder.body;
    const body = {
      v: 1, location: tasting, grant: g1, generation: 1, plane: 'border',
      controller: 'tasting-border', inspector: 'warden', phase: 'remove',
      commandHash: commandHash(cmd), fingerprint: cmd.fingerprint, address: cmd.address,
      seq, at: at(timeMs), verdict, method: 'physical-isolation-inspection', detail,
    };
    return signAlternative(venue.key('warden').privateKey, body);
  }

  setAt(35_000);
  const alt1 = await post(site + '/alt-evidence', 'warden', {
    requestId: 'alt-submit-1',
    packet: altPacket(1, 'residual', 35_000, '边界端口仍残留一条旧 ACL 放行规则，实际隔离尚未完成'),
  });
  assert.equal(alt1.status, 201, JSON.stringify(alt1.data));
  const alt1Id = alt1.data.evidence.id;
  check('alt-evidence-anchored', '替代证据锚定原 border 移除指令哈希与代次 1 策略指纹',
    alt1.data.evidence.verdict === 'residual' && alt1.data.evidence.plane === 'border' &&
    alt1.data.evidence.inspector === 'warden' && alt1.data.evidence.digest.length === 64);

  setAt(36_000);
  const accept1 = await post(`${site}/grants/${g1}/alternative/accept`, 'lead',
    { requestId: 'alt-accept-1', evidenceId: alt1Id });
  assert.equal(accept1.status, 201, JSON.stringify(accept1.data));
  check('partial-evidence-accepted', '审批岗位接受局部 residual 证据，但 g1 不关闭',
    accept1.data.evidence.accepted === true && accept1.data.released === false &&
    accept1.data.state === 'retiring', accept1.data);
  const poolPartial = await request(site + '/pool', auth('organizer'));
  const borderProgress = poolPartial.data.allocations.find((a) => a.grant === g1)
    .controllers.find((c) => c.plane === 'border');
  check('partial-shows-residual', '队列对 border 显示 clear_residual（局部证据仍待清除）',
    borderProgress.next === 'clear_residual' && borderProgress.basis === 'alternative', borderProgress);

  // 越权：调度员/审计员不能接受替代证据，warden 不能自己接受
  const acceptByOrganizer = await post(`${site}/grants/${g1}/alternative/accept`, 'organizer',
    { requestId: 'alt-accept-bad-1', evidenceId: alt1Id });
  check('accept-requires-approver', '替代证据只能由审批岗位接受',
    acceptByOrganizer.status === 403 && acceptByOrganizer.data.error === 'actor_scope', acceptByOrganizer.data);

  // ---- 7. 替代处置改变 edge 依赖的配置 → 旧 edge 证据失效 → 补签后才齐两侧 -------------------
  console.error('阶段 7：托管围栏改写 edge 端口配置，旧 edge 清退不再代表当前结果；edge 补签');
  setAt(40_000);
  const changeRes = await post(`${site}/grants/${g1}/config-changes`, 'organizer', {
    requestId: 'cfg-change-edge-1', plane: 'edge', kind: 'alternative-remediation',
    detail: '替代核查期间对原接入端口施加托管围栏并改写端口转发配置',
  });
  assert.equal(changeRes.status, 201, JSON.stringify(changeRes.data));
  const poolStale = await request(site + '/pool', auth('organizer'));
  const edgeStale = poolStale.data.allocations.find((a) => a.grant === g1)
    .controllers.find((c) => c.plane === 'edge');
  check('surviving-evidence-invalidated', '配置变更后，另一侧 edge 的旧清退被标记为不能代表当前结果',
    edgeStale.next === 'reverify_configuration' && edgeStale.stale === true &&
    edgeStale.staleReason === 'configuration_changed_after_evidence', edgeStale);
  const clearanceStale = await request(`${site}/grants/${g1}/clearance`, auth('reviewer'));
  check('clearance-blocked-by-stale', '存在失效侧证据时不得导出清退证书',
    clearanceStale.status === 409 && clearanceStale.data.error === 'closure_unproven', clearanceStale.data);

  setAt(42_000);
  const alt2 = await post(site + '/alt-evidence', 'warden', {
    requestId: 'alt-submit-2',
    packet: altPacket(2, 'cleared', 42_000, '残留 ACL 规则已随托管围栏清除，边界实际隔离完成'),
  });
  assert.equal(alt2.status, 201, JSON.stringify(alt2.data));
  const alt2Id = alt2.data.evidence.id;
  setAt(43_000);
  const accept2 = await post(`${site}/grants/${g1}/alternative/accept`, 'lead',
    { requestId: 'alt-accept-2', evidenceId: alt2Id });
  assert.equal(accept2.status, 201, JSON.stringify(accept2.data));
  check('alt-cleared-but-waiting-edge', 'border 替代 cleared 已接受，但 edge 待重新核实，g1 仍不释放',
    accept2.data.released === false && accept2.data.state === 'retiring', accept2.data);

  setAt(44_000);
  const edgeReconfirm = await controllerReport('edge', g1RemoveEdge, 'cleared', 44_000);
  const g1Closed = await request(`${site}/grants/${g1}`, auth('reviewer'));
  check('both-sides-current-closes', 'edge 补签（seq3，晚于配置变更）+ border 替代 cleared 后 g1 正式关闭',
    edgeReconfirm.sequence === 3 && g1Closed.data.state === 'closed' && g1Closed.data.retirement === 'revoke',
    { edgeSeq: edgeReconfirm.sequence, state: g1Closed.data.state });
  const g1Audit = await request(`${site}/grants/${g1}/events?limit=20`, auth('reviewer'));
  check('release-audit-trail', '关闭事件记录了两侧证据通道（controller + alternative）',
    g1Audit.data.events.some((e) => e.event === 'allocation_released' &&
      e.detail.planes?.some((p) => p.plane === 'border' && p.lane === 'alternative') &&
      e.detail.planes?.some((p) => p.plane === 'edge' && p.lane === 'controller')),
    g1Audit.data.events.at(-1)?.detail);

  // ---- 正式复用前核对两侧残余证据：导出混合清退证书并离线核验 --------------------------------
  console.error('阶段 8：导出 g1 清退证书（含替代证据）并做离线核验');
  setAt(45_000);
  const certRes = await request(`${site}/grants/${g1}/clearance`, auth('reviewer'));
  assert.equal(certRes.status, 200, JSON.stringify(certRes.data));
  const certificate = certRes.data;
  const verified = verifyClearance(venue.config, certificate);
  check('mixed-clearance-cert', '清退证书一侧为原控制器回执、另一侧为 warden 替代证据',
    verified.evidence[0].kind === 'controller' && verified.evidence[0].controller === 'tasting-edge' &&
    verified.evidence[1].kind === 'alternative' && verified.evidence[1].inspector === 'warden' &&
    verified.generation === 1 && verified.address === '10.42.0.1', verified.evidence);
  writeFileSync(join(folder, 'registry.json'), JSON.stringify(venue.config));
  writeFileSync(join(folder, 'g1-clearance.json'), JSON.stringify(certificate));
  const cli = spawnSync(process.execPath, [join(root, 'service/main.js'),
    '--registry', join(folder, 'registry.json'), '--verify', join(folder, 'g1-clearance.json')],
  { encoding: 'utf8' });
  assert.equal(cli.status, 0, cli.stderr);
  const cliVerified = JSON.parse(cli.stdout);
  check('clearance-offline-cli', 'service/main.js --verify 离线确认混合清退事实',
    cliVerified.digest === verified.digest && cliVerified.evidence[1].kind === 'alternative', cliVerified);

  // ---- 9. 局部证据齐备后重新分配：g2 拿到同一原槽，代次 2 ------------------------------------
  console.error('阶段 9：证据齐备，g2 尝试重新分配原地址（代次 2）');
  setAt(50_000);
  const g2Approve = await post(`${site}/grants/${g2}/approve`, 'lead', { requestId: 'allocate-g2' });
  assert.equal(g2Approve.status, 201, JSON.stringify(g2Approve.data));
  assert.equal(g2Approve.data.state, 'installing');
  const g2Inspect = await request(`${site}/grants/${g2}`, auth('partner'));
  check('reallocation-gen2', 'g2 重新分配到原地址 10.42.0.1 槽位 1，代次递增为 2',
    g2Inspect.data.policy.address === '10.42.0.1' && g2Inspect.data.generation === 2 &&
    g2Inspect.data.clearance.slot === 1,
    { address: g2Inspect.data.policy.address, slot: g2Inspect.data.clearance.slot,
      generation: g2Inspect.data.generation });
  const poolReuse = await request(site + '/pool', auth('organizer'));
  const g2Pool = poolReuse.data.allocations.find((a) => a.grant === g2);
  check('pool-gen2-occupies-slot', '池队列显示槽位 1 由 g2 代次 2 占用且待双侧安装验证',
    g2Pool.slot === 1 && g2Pool.generation === 2 && poolReuse.data.available === 0,
    { slot: g2Pool.slot, generation: g2Pool.generation });

  // ---- 10. 原 border 设备恢复联机，送来真实旧报告：裁定能否参与新一代放行 ----------------------
  console.error('阶段 10：原 border 控制器恢复，迟到的 g1 代次旧清退报告到达并裁定');
  setAt(55_000);
  const latePacket = journals.get('border').observe(g1RemoveBorder, 'cleared', at(12_000));
  const directLate = await post(site + '/observations', tasting + '-border', latePacket);
  check('late-direct-rejected', '迟到旧报告直报当前接口被阶段围栏拒绝（g1 已关闭）',
    directLate.status === 409 && directLate.data.error === 'phase_ended', directLate.data);

  const adjRes = await post(site + '/late-reports', 'organizer',
    { requestId: 'late-adjudicate-g1', packet: latePacket });
  assert.equal(adjRes.status, 201, JSON.stringify(adjRes.data));
  const adjudication = adjRes.data.lateReport.adjudication;
  check('late-report-authentic', '迟到报告通过原 border 公钥验签且精确匹配 g1 代次移除指令',
    adjudication.report.commandHashMatches === true && adjudication.report.controller === 'tasting-border' &&
    adjudication.report.generation === 1 && adjudication.report.verdict === 'cleared',
    adjudication.report);
  check('late-report-not-for-gen2', '裁定：真实旧报告属于 g1 代次 1，不能参与 g2 代次 2 的放行',
    adjudication.participatesInNewGenerationRelease === false &&
    adjudication.route === 'historical_record' &&
    adjudication.currentOccupant?.grant === g2 && adjudication.currentOccupant?.generation === 2 &&
    adjudication.reasons.includes('named_grant_closed') &&
    adjudication.reasons.includes('address_generation_superseded'),
    { route: adjudication.route, reasons: adjudication.reasons, currentOccupant: adjudication.currentOccupant });
  const lateList = await request(site + '/late-reports', auth('reviewer'));
  check('late-report-trail', '审计/值班岗位可分页查到该迟来报告及裁定',
    lateList.data.reports.length === 1 && lateList.data.reports[0].digest === adjudication.report.digest);
  const adjRetry = await post(site + '/late-reports', 'organizer',
    { requestId: 'late-adjudicate-g1', packet: latePacket });
  check('late-adjudication-idempotent', '同一裁定请求精确重试返回 200', adjRetry.status === 200);

  // ---- 11. 恢复的 border 与在线 edge 为 g2 代次 2 重新签安装验证，新准入放行 -------------------
  console.error('阶段 11：两侧为 g2 代次 2 取得全新安装验证，新活动放行');
  setAt(56_000);
  const g2EdgeInstall = (await request(`${site}/work/${g2}`, auth(tasting + '-edge'))).data.command;
  await controllerReport('edge', g2EdgeInstall, 'verified', 56_000);
  setAt(57_000);
  const g2BorderInstall = (await request(`${site}/work/${g2}`, auth(tasting + '-border'))).data.command;
  await controllerReport('border', g2BorderInstall, 'verified', 57_000);
  setAt(58_000);
  const g2Decision = await request(`${site}/grants/${g2}/decision`, auth('partner'), venue.slides);
  const g2Denied = await request(`${site}/grants/${g2}/decision`, auth('partner'), venue.management);
  const lateDigest = adjudication.report.digest;
  check('gen2-released-fresh', 'g2 代次 2 凭全新双侧安装证据放行到 slides，且旧报告摘要不在其证据中',
    g2Decision.data.decision === 'allow' && g2Decision.data.source === '10.42.0.1' &&
    g2Decision.data.generation === 2 &&
    g2Decision.data.evidence.every((e) => e.phase === 'install' && e.verdict === 'verified') &&
    !JSON.stringify(g2Decision.data.evidence).includes(lateDigest),
    { decision: g2Decision.data.decision, generation: g2Decision.data.generation,
      evidence: g2Decision.data.evidence.map((e) => ({ plane: e.plane, seq: e.sequence, verdict: e.verdict })) });
  check('gen2-scope-holds', 'g2 仍只能访问批准目的内服务，管理面被拒绝',
    g2Denied.data.decision === 'deny' && g2Denied.data.reason === 'destination_denied', g2Denied.data.reason);

  const report = {
    scenario: 'control-side-loss-alternative-clearance',
    location: tasting, address: '10.42.0.1',
    grantLegacy: g1, grantNext: g2,
    timeline: {
      legacyGeneration: 1, nextGeneration: 2,
      lossScope: outage, custody: { id: custody.id, custodian: custody.custodian, status: custody.status },
      randomApproveResults: randomResults,
      alternativeEvidence: { first: alt1.data.evidence.id, cleared: alt2.data.evidence.id },
      configChange: changeRes.data.change,
      lateReport: { digest: lateDigest, adjudication },
      finalDecision: { decision: g2Decision.data.decision, generation: g2Decision.data.generation, source: g2Decision.data.source },
    },
    checks,
    allChecksPassed: checks.length,
  };
  console.log(JSON.stringify(report, null, 2));
  console.error(`\n替代核查演练完成：${checks.length} 项核对全部通过。`);
} finally {
  if (server?.listening) await disconnect(server);
  for (const journal of journals.values()) journal.close();
  desk?.close();
  await rm(folder, { recursive: true, force: true });
}
