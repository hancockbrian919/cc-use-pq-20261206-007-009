# 活动场地临时网络准入台

活动参与方按用途申请临时接入。运营审批从隔离网段分配一个地址并签发两份指令。接入侧和边界侧分别确认实际安装并各自签名。两侧对同一代地址的同一政策存在有效确认时，系统才对已授权目的服务返回允许。撤销或到期立即停止准入。该地址留在清退区，直到两侧都确认撤除干净后才重新分配。

此服务负责控制面和独立证据。接入侧负责根据现场实际状态核实终端绑定，边界侧负责核实边界隔离。控制器命令行提供本地持久记录与签名能力，由各操作员根据实际隔离状态选择证明内容。它不会配置路由器或发起到目的服务的连接。示例和验收仅使用本地合成控制器与环回 HTTP。

## 运行

使用 Node.js 22.23.4、npm 10.9.9 和内置 SQLite。通过实际接口执行验收时无需联网。

```sh
npm test
npm run build
npm run acceptance
npm run alternative
npm start -- --registry ./venue.json --issuer ./issuer.pem --database ./venue.sqlite --port 8080
```

服务绑定 IPv4 环回地址。跨主机接入应由可信 HTTPS 入口提供传输保护。为签署方与控制器分别保管 Ed25519 私钥，使用独立高熵 Bearer 凭据，注册表只含凭据的 SHA-256 摘要及公钥。操作者可以按照 `samples/venue.js` 生成自己的本地注册表和凭据。已建账本绑定可信注册表的实质内容，允许等价的无序清单重排。

## 注册表

顶层字段为 `version`（1）、`issuer`（无填充 base64url 的 Ed25519 DER SPKI 公钥）、`clockSkewMs`、`locations`、`services`、`principals`。

- 地点包含 `id`、`cidr`、`spareSlots`、`purposes` 和 `controllers`。每个网络使用对齐、互不重叠的私有 IPv4 /24 至 /30。槽位按地址偏移编号，从第一个可分配主机起为 1，`spareSlots` 永远不发给临时终端。
- 服务包含 `id`、私有 IPv4 `address` 与 TCP `port`。可列出的服务须位于临时网段之外。用途由 `id`、允许的 `services` 及最长毫秒数 `maxDuration` 构成。
- 每个地点的两个 `controllers` 键分别为 `edge` 和 `border`。每个包含唯一 `id`、独立的 `key` 和 `tokenHash`。主体包含 `id`、`role`、允许的 `locations` 和 `tokenHash`，可担任参与方、调度员、审批员或审计员；另有可选的 `verifier` 角色（独立资格值班人），必须携带与控制器、签发方互不相同的 Ed25519 `key`（无填充 base64url SPKI），用于签署控制侧失联后的替代核查与托管回执。注册表只含凭据摘要与公钥，账本指纹绑定全部实质内容。
- 终端标识由参与方申请填报。同地点不允许同一终端有两个未结请求，接入控制器必须核对批准计划中的参与方和现场真实终端。

时钟以 Unix 毫秒计，中央账本保持已处理时间的单调下限。允许时间从批准起计，达到截止时刻后停止。地点有下一次有效操作时即处理该地点的到期清退，已到期作业不会再由该地点提供安装指令。收到清退确认时，控制台要求不能以未来时刻证明已经清理。

## 接口

以下路径统一以 `/v1/locations/L` 开头，其中 `L` 是地点 ID，`G` 是准入申请 ID。所有请求带 `Authorization: Bearer …`，写入发送不超过 24 KiB 的 UTF-8 JSON。写入首次成功为 201，精确重试为 200。读结果禁用缓存。

| 方法与后缀 | 用途 |
| --- | --- |
| POST `/grants` | 参与方提交 `requestId`、`terminal`、`purpose`、`services` 和毫秒 `duration` |
| GET `/grants`，`/grants/G` | 查询申请及当前证据。参与方只看自己的申请 |
| POST `/grants/G/approve`，`/decline`，`/revoke` | 审批员提交含 `requestId` 的决定 |
| POST `/grants/G/release` | 申请方申请释放自己的权限 |
| GET `/work` | 受权控制器获取本地点本侧当前阶段的签名指令，按地址槽位分页 |
| GET `/work/G` | 受权控制器检查指定分配现阶段指令 |
| POST `/observations` | 控制器提交签名观察事实 |
| POST `/grants/G/decision` | 申请方提供 `{address, port}`，获得该 TCP 目的地址的允许或拒绝及依据 |
| GET `/pool` | 运营岗位查询尚可分配地址、正在清退的地址及具体待证 |
| GET `/events`，`/grants/G/events` | 审计员读取按事件序号分页的业务记录 |
| GET `/grants/G/commands/edge`，`/grants/G/evidence/edge` | 审计员读取该侧历史签名指令及原回执，亦可使用 `border` |
| POST `/grants/G/proof` | 审计员指定目的地址，导出当时可用的权限及独立签名 |
| GET `/grants/G/clearance` | 审计员对已完成撤除的分配导出清退证据 |
| POST `/control-outages` | 调度员/审批员登记控制侧失联，精确到 `grant`、槽位、地址代次与 `edge`/`border` 侧面 |
| GET `/control-outages` | 运营岗位分页读取失联登记 |
| POST `/custodies` | 调度员/审批员把原接入端口移交注册的独立核查值班人（可附其签名托管回执） |
| GET `/custodies` | 运营岗位分页读取托管记录 |
| POST `/alt-evidence` | `verifier` 角色提交替代清退事实（独立 Ed25519 签名，锚定原移除指令哈希与策略指纹） |
| GET `/grants/G/alternative` | 运营/审计岗位分页读取该分配的替代证据及接受状态 |
| POST `/grants/G/alternative/accept` | 审批员接受一份替代证据；两侧当前残余证据齐备时才关闭分配 |
| POST `/grants/G/config-changes` | 调度员/审批员登记替代处置引起的侧面配置变更，使变更前的旧证据失去当前代表性 |
| POST `/late-reports` | 运营/审计岗位对恢复联机的原控制器迟来签名报告做验签与代次裁定并存档 |
| GET `/late-reports` | 运营/审计岗位分页读取迟来报告及裁定 |

列表接收 `after` 和 `limit`，下一个开区间起点由 `nextCursor` 提供。工作队列在读页之间可以变化，重新检查现场时从第一页开始。

## 对照指令与观察

签名对象形如 `{body, signature}`。签名字节是用途域、一字节换行及按字段名排序的紧凑 JSON，数组保留原顺序。指令、观察和证书的域分别为 `venue-access:job:v1`、`venue-access:observation:v1`、`venue-access:decision:v1`。观察中的 `commandHash` 是对应指令签名输入的 SHA-256 小写十六进制。消息作用域包括地点、控制侧、控制器身份、准入 ID、槽位代次和阶段。安装可回传 `verified` 或 `deviation`，清退可回传 `cleared` 或 `residual`。同一分配及控制侧按不断增加的 `seq` 和非递减的观察时间治理新旧回执。完全相同的已受理回执在阶段结束后仍可确认。

在本侧开始实际核实前检查所收指令，完成后按真实结果签署。分别用 `--inspect` 查验作用域，或提供本侧签名文件与账本生成观察。网络不通时用 `--last` 和地址取回已保存的最后一份观察。

```sh
node attest/cli.js --help
node attest/cli.js --registry ./venue.json --location tasting --plane edge --command ./job.json --inspect
node service/main.js --registry ./venue.json --verify ./certificate.json
```

离线核验确认可信注册表下当时有效的访问或已清退事实。在线使用仍应调用当前决策。依赖清退事实来复用地址时，现场系统要持续维持代次隔离和本侧拒绝旧指令的边界。

## 控制侧失联后的替代核查

清退只收到一侧签名、原控制器随机房撤下无法联机时，准入台按以下顺序办理，任何一步都不会把未证实的原槽直接释放：

1. **登记失联并锁定范围**：`POST /control-outages` 必须指明 `grant` 与 `plane`；账本据此记录确切的地址、槽位、地址代次（`grants.generation`）、安全侧面和原控制器身份。同一 `(grant, plane, generation)` 只允许一条失联记录，重复请求按 `requestId` 幂等。
2. **继续隔离原槽**：原分配在两侧残余证据齐备前保持 `retiring`，`chooseSlot` 与部分唯一索引都不会把该槽发给新申请；托管期间随机到来的新请求审批一律得到 `pool_full`。
3. **先托管原端口（可选的过渡措施）**：当另一侧（接入侧 `edge`）已有**当前有效**的 `cleared` 证据时，调度员/审批员可 `POST /custodies` 把原接入端口移交给注册的 `verifier` 值班人；托管人可用 `venue-access:custody-receipt:v1` 域签署回执。托管只建立封存与责任记录，**不代替清退**。
4. **接受独立替代证据**：`verifier` 用自己的密钥在 `POST /alt-evidence` 提交 `venue-access:alternative-clearance:v1` 签名事实。证据体携带原侧面控制器身份、`phase:'remove'`、原移除指令的 `commandHash`、原策略 `fingerprint`、地址与代次，说明它覆盖的是原配置遗留的确切部分；准入台要求存在同范围失联记录、指令哈希与指纹全部吻合、序号/时间不倒退。证据可以先报 `residual`（局部证据）再补 `cleared`。
5. **有权岗位接受**：只有 `approver` 能 `POST /grants/G/alternative/accept`。接受 `cleared` 后，统一的双侧当前证据判定（原控制器回执与已接受替代证据合并计算）通过才关闭分配；清退证书的对应 `proof.kind` 为 `alternative`，含替代签名与审批接受记录，仍可用 `service/main.js --verify` 离线核验。
6. **配置变更失效规则**：若替代/托管处置改变了某一侧清退证据所依赖的配置，`POST /grants/G/config-changes` 登记后，晚于证据观察时间的变更会把该侧旧证据标记为 `reverify_configuration`（`current:false`），池报告、清退证书与复用关闭都会拒绝仅凭旧证据放行；该侧（若仍在线）必须对同一代次指令重新现场核实并补签。
7. **正式复用核对两侧**：g1 关闭并导出清退证据后，下一场活动的申请才能批准到同一槽位，代次递增；新一代放行只承认新一代的双侧安装验证。
8. **迟来的原控制器报告**：恢复联机的原设备送来真实旧报告时，可直接 `POST /observations`（已关闭代次会得到 `phase_ended`），或由值班员 `POST /late-reports` 提交裁定：端点用注册控制器公钥验签、比对原指令哈希，并给出 `route`（`observation_intake` 或 `historical_record`）、原因与 `participatesInNewGenerationRelease:false`。旧代次移除报告在作用域、代次与阶段围栏下永远不能参与新一代放行；若报告在其原阶段仍开放时到达，则仍走原签名通道正常完成清退。

完整时间线演练（确定性时钟、真实环回 HTTP、两个控制器本地日志、warden 独立密钥、混合证书离线 CLI 核验、32 项断言）：

```sh
npm run alternative
```

演练脚本为 `scripts/alternative-check.js`，输出结构化 JSON 报告（`checks` 与 `timeline`），任一核对失败以非零状态退出；对应单元/集成测试在 `tests/alternative.test.js`。
