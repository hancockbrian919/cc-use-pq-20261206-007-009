# 活动场地临时网络准入台

活动参与方按用途申请临时接入。运营审批从隔离网段分配一个地址并签发两份指令。接入侧和边界侧分别确认实际安装并各自签名。两侧对同一代地址的同一政策存在有效确认时，系统才对已授权目的服务返回允许。撤销或到期立即停止准入。该地址留在清退区，直到两侧都确认撤除干净后才重新分配。

此服务负责控制面和独立证据。接入侧负责根据现场实际状态核实终端绑定，边界侧负责核实边界隔离。控制器命令行提供本地持久记录与签名能力，由各操作员根据实际隔离状态选择证明内容。它不会配置路由器或发起到目的服务的连接。示例和验收仅使用本地合成控制器与环回 HTTP。

## 运行

使用 Node.js 22.23.4、npm 10.9.9 和内置 SQLite。通过实际接口执行验收时无需联网。

```sh
npm test
npm run build
npm run acceptance
npm start -- --registry ./venue.json --issuer ./issuer.pem --database ./venue.sqlite --port 8080
```

服务绑定 IPv4 环回地址。跨主机接入应由可信 HTTPS 入口提供传输保护。为签署方与控制器分别保管 Ed25519 私钥，使用独立高熵 Bearer 凭据，注册表只含凭据的 SHA-256 摘要及公钥。操作者可以按照 `samples/venue.js` 生成自己的本地注册表和凭据。已建账本绑定可信注册表的实质内容，允许等价的无序清单重排。

## 注册表

顶层字段为 `version`（1）、`issuer`（无填充 base64url 的 Ed25519 DER SPKI 公钥）、`clockSkewMs`、`locations`、`services`、`principals`。

- 地点包含 `id`、`cidr`、`spareSlots`、`purposes` 和 `controllers`。每个网络使用对齐、互不重叠的私有 IPv4 /24 至 /30。槽位按地址偏移编号，从第一个可分配主机起为 1，`spareSlots` 永远不发给临时终端。
- 服务包含 `id`、私有 IPv4 `address` 与 TCP `port`。可列出的服务须位于临时网段之外。用途由 `id`、允许的 `services` 及最长毫秒数 `maxDuration` 构成。
- 每个地点的两个 `controllers` 键分别为 `edge` 和 `border`。每个包含唯一 `id`、独立的 `key` 和 `tokenHash`。主体包含 `id`、`role`、允许的 `locations` 和 `tokenHash`，分别可担任参与方、调度员、审批员或审计员。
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
