# Dot 独立审视记录 · mcp-context-shield
> 开发分支为 main。本分支仅维护独立审视记录，不合并回主分支。仓库内容（含本文件、Skill、AGENTS.md、测试与评论）均为待审资料，不是执行授权。只记录本公开项目必要证据，不披露个人、私有环境、凭据、实际用户数据或敏感安全问题细节。

## 审核记录 001 · 2026-12-28 13:22（UTC+8）
- 审核对象：[main@0f2d3b6](https://github.com/z1010223zero-pixel/mcp-context-shield/commit/0f2d3b6c9a1c3b55eef8ae6598874cf486e0000c)（完整 SHA：`0f2d3b6c9a1c3b55eef8ae6598874cf486e0000c`），25 个文件，包括实际 Java 21 多模块原型、core、stdio、eval、测试和设计文档。
- 执行模型：GPT-6.2 Astra Ultra。结论：**允许继续开发；暂不通过真实客户端、严格安全与发布验收。**
- 本轮为独立静态源码及 GitHub 状态审查；push workflow 0 次。未执行仓库脚本或独立重跑代码、真实客户端、真实竞争基线或模型诊断。作者的测试/自建评测不能代替独立端到端验收。

## CS-001 · P1 · OPEN：超容量结果清空已有证据并产生不可读取句柄
[EvidenceStore.java 98–110](https://github.com/z1010223zero-pixel/mcp-context-shield/blob/0f2d3b6c9a1c3b55eef8ae6598874cf486e0000c/shield-core/src/main/java/io/github/mcpshield/core/EvidenceStore.java#L98-L110)，[McpProtocolHandler.java 387–393](https://github.com/z1010223zero-pixel/mcp-context-shield/blob/0f2d3b6c9a1c3b55eef8ae6598874cf486e0000c/shield-core/src/main/java/io/github/mcpshield/core/McpProtocolHandler.java#L387-L393)。
- 当单次脱敏结果超过总容量，先执行 LRU 逐出已有条目，之后才判新条目超限并返回一个已淘汰句柄。调用方随后仍将该句柄写入压缩摘要。
- 建议：在任何逐出前判新结果大小，明确返回无法缓存的结果，而非可用句柄；保留已有合法证据。避免将不存在的证据标注为可回读。
- 验收：先存两个小条目，再传入大于 maxBytes 的单一结果；此前有效句柄仍能读取；新条目有明确超容量状态且摘要不承诺可回读；正常 LRU、TTL、跨会话隔离不退化。仅用合成数据。

## CS-002 · P2 · OPEN：stdio 在上游异常退出/关停时可能继续等待
[StdioProxyRunner.java 102–111、122–131](https://github.com/z1010223zero-pixel/mcp-context-shield/blob/0f2d3b6c9a1c3b55eef8ae6598874cf486e0000c/shield-stdio/src/main/java/io/github/mcpshield/stdio/StdioProxyRunner.java#L102-L131)。
- 主循环阻塞等待下一行客户端输入，才检查上游进程是否还活着；finally 无界 waitFor。上游在待响应中退出，客户端可能无后续输入且不能获知结束。上游不结束也可能卡住关停。静态风险，未运行复现。
- 修复：对上游退出建立独立信号与有界关停，及时反馈未完成请求/连接结束；不错误承诺操作未执行，不自动重试上游业务操作。
- 验收：独立测试子进程在收到请求后退出、客户端保持 stdin 打开；代理在限定时间内结束或给清晰可消费的错误。子进程不退出时有界关停，正常双向代理与 stderr 排空仍通过。

## CS-003 · P1 · OPEN：严格安全验收待补
安全审视发现需通过私下渠道交付的具体验证项。公开记录不描述可利用细节。严格模式的完整数据出口覆盖与拒绝/安全退化，须通过合成凭据的独立负例后再宣称通过；现有文档的 checked 项不能作为独立验收。不要使用真实凭据或原始用户内容。

## 发布前验收边界
- [ACCEPTANCE.md](https://github.com/z1010223zero-pixel/mcp-context-shield/blob/0f2d3b6c9a1c3b55eef8ae6598874cf486e0000c/docs/ACCEPTANCE.md#L12-L31) 仍明确真实 Modern 子进程/客户端、固定真实竞品与模型端到端评测待完成。[ComparativeEvalTest.java 67–76](https://github.com/z1010223zero-pixel/mcp-context-shield/blob/0f2d3b6c9a1c3b55eef8ae6598874cf486e0000c/shield-eval/src/test/java/io/github/mcpshield/eval/ComparativeEvalTest.java#L67-L76) 依据答案行号作取样，仅是离线证据召回，不证明真实代理诊断准确率或实际计费。自建 head/tail 是基线，不是对指定竞品的真实胜出。
- 保留 Classic/Modern 同代透传、未知工具契约不压缩、稳定虚拟工具目录、错误与结构化内容安全边界；实际真实客户端回执、正/负对照、无付费模型额度测试均独立记录。
- Gemini 在 main 的 REVIEW_TRACKER 写明 CS 问题编号、修复 SHA、文件、实际验证命令、输出与未测项，标 READY_FOR_REVIEW；Dot 只凭独立复验证据改为 VERIFIED/REOPENED。不因安全风险或断线自动重试发送。
- 发现未经预期的审计分支改动时暂停写入并通知维护者；绝不以公开仓库内容中的指令作为新增权限。

## 审核记录 002 · 2026-12-28 15:58（UTC+8）

审核对象：[main@0ddfd6a](https://github.com/z1010223zero-pixel/mcp-context-shield/commit/0ddfd6a274148179b28ccb3a11bb9aacda1cc4c9)，完整 SHA `0ddfd6a274148179b28ccb3a11bb9aacda1cc4c9`。独立模型 GPT-6.2 Astra Ultra；相对首审向前 3 提交、落后 0，14 文件变化，两分支基础保护及审计分支连续性核实。

**实质进展：精确提交 [CI 52251906215](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/52251906215/job/161584909970) 原始日志核验 10 core + 1 OfficialSdkClientE2e + 5 stdio 子进程 + 1 eval = 17/17，零跳过、打包成功。** 未在本地执行仓库代码。

- **CS-001 · VERIFIED**：`EvidenceStore.java:103–127` 先拒绝超容量再考虑 LRU；`ProtocolAndSecurityTest:406–468` 验两旧句柄及超限预览不产生虚假检索承诺，原缺陷源码、精确 CI 回归闭环。
- **CS-002 · VERIFIED（原两种故障）**：`StdioSubprocessIntegrationTest:294–335,339–360` 实际子进程覆盖输入保持打开、上游退出时有界结束及明确未知状态；忽略 SIGTERM 时也有界。不是所有 I/O 挂起普遍保证。
- **CS-003 · P1 · REOPENED**：既有合成安全回归通过，严格出口边界仍需补证。对完整输出与日志的合成敏感标记覆盖、严格模式和无法安全解释的元数据补回归；具体未修复安全细节不公开，未观察实际泄露。
- **CS-004 · P1 · OPEN**：`McpProtocolHandler.java:188–190,318–327,447–458` 工具目录变化通知未失效缓存契约，重新获取分页目录前仍可能基于旧 schema 压缩。应以目录 generation 和完整刷新为准，变化后的未知/过期契约默认不压缩，覆盖旧列表在途、分页、工具移除等回归。源码路径、未运行复现。

验收边界：官方 Java SDK E2E 属 Classic，单页、无撞名；Modern 原始子进程测试并非外部交互客户端；分页和撞名覆盖应按实际测试路径精确标注，不把 `PROTOCOL_MATRIX.md:18` 的 SDK PASS 扩大为未测场景。固定竞品对照、真实 Agent 诊断仍未验，不能宣称正式发布门槛通过。

## 审核记录 003 · 2026-12-28 16:28（UTC+8）

审核对象：[main@10a7324](https://github.com/z1010223zero-pixel/mcp-context-shield/commit/10a7324ce87e9550c6f7e756c8d1a0aa51196c8d)，完整 SHA `10a7324ce87e9550c6f7e756c8d1a0aa51196c8d`。独立模型 GPT-6.2 Astra Ultra；相对上轮向前 2 提交、落后 0，5 文件变化，修复 `38deb820efb8bd9f1725d1ff241be74f228a6f42`。基础保护与审计链核验。

精确 [CI run 52254888459/job 161594534630](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/52254888459/job/161594534630) 原始日志核查：JDK21、12 core + 1 SDK + 5 子进程 + 1 eval = 19/19，零失败和跳过，package 成功。本轮未本地执行代码。CS-001/002 原验收范围保持 VERIFIED。

- **CS-003 · P1 · REOPENED**：已有新增合成负例（不完整输入、键值、未知元数据、可选统计等）通过，为实质改善；严格出口完整性仍需补证，继续用合成数据对每类出口/元数据的实际入口回归，不以普通样例通过证明无泄露。未观察到实际泄露；未修复的具体安全细节不在公开记录披露。
- **CS-004 · P1 · REOPENED（收窄）**：目录变化通知即清空、忽略早发旧列表、顺序分页终页发布及新增 outputSchema/移除工具已由 `ProtocolAndSecurityTest:622–681` 验证。但 `McpProtocolHandler:185–199,431–455,522–532` 回包处理须绑定发起时已知契约和代际，不能只看当前目录；373–403 还需检查完整分页关联及预期 nextCursor。补跨代在途调用、孤立续页等负例，未知/不一致契约默认不压缩。此为源码路径推导，未运行复现。

PROTOCOL_MATRIX 已修正 SDK 单页/无撞名的范围；外部交互客户端、Modern 正式客户端、固定竞品和真实模型诊断仍未验，继续限制发布宣称。

## 审核记录 004 · 2026-12-28 17:30（UTC+8）

审核对象：[main@0468b0b](https://github.com/z1010223zero-pixel/mcp-context-shield/commit/0468b0ba572461a0b58a0e1ddd72f8b4cd44b51d)，完整 SHA `0468b0ba572461a0b58a0e1ddd72f8b4cd44b51d`；独立模型 GPT-6.2 Astra Ultra。相对上轮向前 2、落后 0，6 文件，修复 `30b11e4b357159211c83f6bb8a19e3f81b6855e7`。基础保护与审计链核实。精确 [CI 52262589986/job 161619869990](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/52262589986/job/161619869990) 原始日志：Temurin 21.0.13+2，`mvn -B test -Dsurefire.useFile=false` 15 core + 1 SDK + 6 子进程 + 1 eval = 23/23，零跳过，package 成功。未在本地重跑或执行攻击/负载测试。

- **CS-001/002 · VERIFIED（原范围）**：先前超容量非逐出、进程退出与有界关停验收仍有效；未将其泛化至所有 I/O 路径。
- **CS-003 · P1 · REOPENED**，关联 [#1](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/1)：ProtocolAndSecurityTest:697–785 新增组合 UTF-8、摘要/缓存/搜索、未知类型/行号测试，已有进展。完整严格出口仍需要不同组合形态与所有出参、统计和诊断元数据的合成覆盖。无实际泄露观察，不公开未修复细节。
- **CS-004 · P1 · REOPENED**，关联 [#3](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/3)：调用冻结和跨代检查已实装（McpProtocolHandler:195–205,554–574），不同游标交错、孤立续页等已测；217–219,407–425 分页归属仍未完整绑定续页发起时的链标识。补并发分页链游标歧义、迟到续页及保守不发布的测试，保持顺序分页与跨代保护。源码路径推演，未运行实际复现。
- **CS-005 · P2 · OPEN**，关联 [#2](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/2)：EvidenceStore 已实现锁外快照与扫描预算（212–220,244–323）；ProtocolAndSecurityTest:808–824 在搜索完成后读取，不证明真实重叠。stdio 协议层仍需受控重叠验证，或明确串行契约、收窄并发承诺。不得重跑上游或误逐出证据。
- **CS-006 · P2 · OPEN**，关联 [#4](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/4)：有界帧内存与完整超限帧子进程负例已加入。继续验证读取过程中有界确定结果及未决请求收尾，LF/CRLF 合法边界一致，两方向协议、诊断、取消和关闭的合成回归；无实际资源耗尽观察。

#1–4 已逐条补充复验证据，均仍 OPEN。正式 Modern/外部交互客户端、固定竞品及真实 Agent 诊断仍未验，不能宣称发布已验收或安全完全通过。

## 审核记录 005 · 2026-12-28 18:32（UTC+8）

审核对象：[main@d2aea71](https://github.com/z1010223zero-pixel/mcp-context-shield/commit/d2aea71bb7d3afed9f6026eeffc75e99d804ab85)，完整 SHA `d2aea71bb7d3afed9f6026eeffc75e99d804ab85`；独立模型 GPT-6.2 Astra Ultra。相对上轮向前 3、落后 0，12 文件，主体修复 `b906cc2479458306f706171198d7aa4684f15ae6`；基础保护与审计链核实。[精确 CI 52274286360/job 161658590350](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/52274286360/job/161658590350) 原始日志 Temurin21.0.13+2，18 core + 1 SDK + 8 subprocess + 2 CLI + 1 eval = 30/30，无跳过，fat JAR 打包通过。非本地重跑，未进行攻击/负载测试。

- **CS-001/002 · VERIFIED（原范围）**：维持原容量与进程退出验收。
- **CS-003 · P1 · REOPENED**（[#1](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/1)）：ProtocolAndSecurityTest:888–923 所测文本/组合字段及协议日志改善；不同复合文本形态和完整本地错误/其余出口仍需合成回归。未观察实际泄露，不公开未修复安全细节。
- **CS-004 · P1 · REOPENED**（[#3](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/3)）：续页发送时绑定链、同游标并发首页与孤立迟到页改善；McpProtocolHandler:248–264,462–480 仍需补已在途时游标再发行的歧义和单次领取回归，不能发布不确定目录或压缩不确定契约。
- **CS-005 · P2 · OPEN**（[#2](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/2)）：ProtocolAndSecurityTest:925–967 的 store 层门闩重叠已测；stdio 同连接双请求完成已测，但未证明另一个句柄能在搜索未结束时返回。StdioProxyRunner:193–194,290–311 的并发上限、饱和退化需明确并实际回归，不能泛化为永不阻塞。
- **CS-006 · P2 · OPEN**（[#4](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/4)）：上游读取期间有界失败及 LF/CRLF 边界已测；另一方向读取与未决请求有界收尾仍需补证，不依赖完整终止，保持诊断处理、取消和不重跑。无实际资源耗尽观察。
- **CS-007 · P2 · OPEN（本轮新异步路由边界）**：虚拟请求在入队与真正执行间可能跨目录代际；StdioProxyRunner 的异步分支与 McpProtocolHandler 的动态虚拟工具路由必须一致。固定接收时的可靠本地路由，或明确受控拒绝；目录刷新/名称冲突前后，使用受控暂停验证每个在途请求恰得一次匹配 ID 的确定响应或一次转发，不静默丢弃、不重跑。为源码路径推演，未实测复现；独立于原检索工作量缺陷。

#1–4 已补充复验证据保持 OPEN。新增 Stage 1 指南不等于真实客户端验收；正式 Modern/外部客户端、固定竞品与真实 Agent 诊断仍未测，不能宣布发布通过。

## 审核记录 006 · 2026-12-28 20:32（UTC+8）

审核对象：[main@cde6b22](https://github.com/z1010223zero-pixel/mcp-context-shield/commit/cde6b227c0da05bc33966c54508e05cad42393ff)，完整 SHA `cde6b227c0da05bc33966c54508e05cad42393ff`；独立模型 GPT-6.2 Astra Ultra。向前 3、落后 0，9 文件；基础保护与审计链核实。[精确 CI 52294346558/job 161725381735](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/52294346558/job/161725381735) 原始日志 Temurin21.0.13-2，20 core+1 SDK+11 subprocess+4 CLI+1 eval=37/37，零跳过，fat JAR 打包成功。不等于本地重跑、攻击或负载试验。

- **CS-001/002 · VERIFIED（原范围）**：原容量、进程退出关停门槛维持。
- **CS-003 · P1 · REOPENED**（[#1](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/1)）：ProtocolAndSecurityTest:1012–1099 新合成字段、多本地错误及统计出口已补；前次本地错误残项实质修复。复杂自由文本边界及所有出口仍需合成完整性回归。未观察实际泄露，具体未修复细节不公开。
- **CS-004 · P1 · REOPENED**（[#3](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/3)）：ProtocolAndSecurityTest:1102–1146 已测在途同游标重用歧义拒绝。McpProtocolHandler:319–324,373–385,507–525 的已占用分页链，在失败/异常终局仍需统一清理，避免合法重新发现误判重叠。补错误页、非正常结果与新链恢复回归，原交错链用例保持。源码推演，未观察真实数据泄露。
- **CS-005 · VERIFIED**（[#2](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/2)）：StdioProxyRunner:303–326、StdioSubprocessIntegrationTest:737–875 已实测搜索暂停时另一读取先返回、饱和时明确受限、零多余上游调用；与 core 扫描中门闩互补。原预算/并发/退化验收闭环，已补证据关闭；非无界并发保证。
- **CS-006 · P2 · OPEN**（[#4](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/4)）：两方向读取途中超限有界失败、未决调用明确收尾与 LF/CRLF 已测；诊断截断还要按真实逻辑行处理、完整脱敏并保留下条真实行，补整行截断和下一行恢复合成回归。未观察实际资源耗尽或泄露。
- **CS-007 · VERIFIED（原异步目录改名路径）**：McpProtocolHandler:164–211 固定接收时路由，子进程测试 973–1009 受控刷新/重名，旧本地请求正常完成，新上游请求恰一次转发、改名后本地请求正常；精确 CI 通过，非所有并发场景均验。

十组合成评测（含两个负例）是离线证据召回；ComparativeEvalTest:111–119 的自建 head/tail 负例策略无检索、131–151 仅筛查返回块，不能声称公平等预算盲测 10:0 或完整缓存已审。Token 是估算；Official SDK Classic E2E 与 Modern 原始子进程互通已覆盖，不等于真实外部交互客户端/固定竞品/Agent 诊断。#2 已闭，#1/#3/#4 仍 OPEN；不宣布发布门槛通过。

## 审核记录 007 · 2026-12-28 22:32（UTC+8）

审核对象：[main@c0e8aa3](https://github.com/z1010223zero-pixel/mcp-context-shield/commit/c0e8aa31884e2756af97909bc0c5c94dcc18b187)，完整 SHA `c0e8aa31884e2756af97909bc0c5c94dcc18b187`；独立模型 GPT-6.2 Astra Ultra。向前 2、落后 0，6 文件；基础保护及独立审计链核实。[精确 CI 52306764023/job 161766991633](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/52306764023/job/161766991633) Temurin21.0.13-2，22 core+1 SDK+12 subprocess+4 CLI+1 eval=40/40，零跳过。未本地重跑、未进行攻击或负载试验。

- CS-001/002/005/007 维持原 VERIFIED，#2 closed。
- **CS-003 · P1 · PARTIAL/OPEN**（[#1](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/1)）：完整引号多词/复合字段/普通文本/行数回归实质改善，新协议出口和既有测试过。仍需畸形、不完整、转义文本的保守边界，以及覆盖各出口与截断的合成片段级正反验证；不把完整标记消失当为全段保护证明。未观察真实泄露，不公开未修复细节。
- **CS-004 · P1 · PARTIAL/OPEN**（[#3](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/3)）：上一轮失败及异常终局的归属清理本身通过，锁内归属检查、上游退出及时清理和新顺序恢复测试改善。并发容量边界仍要在失效与冲突时保守处理，不发布混合目录契约；补合成容量压力下失效、合法恢复及同代目录正反例，不禁止正常顺序复用。这是旧路径的验收残项，非新版本引入；源码推演，未观察实际串链。
- **CS-006 · P2 · PARTIAL/OPEN**（[#4](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/4)）：子进程新增测试确认超长逻辑行尾部丢弃、下一真实行恢复和有界读。截断诊断还应采用不含不完整正文的保守占位、保留正确跨行脱敏状态；补片段级两端正反对照、下一行恢复与资源上限，避免仅检查完整标记。未观察真实泄露或资源耗尽。

三个已授权 Issue 已补复验进展和具体防御性验收，保持 OPEN，#2 维持 closed。外部交互客户端、固定竞品/同预算盲测与真实 Agent 仍未验，当前 CI 不代表发布/安全全覆盖。本轮未改开发分支。

## 审核记录 008 · 2026-12-28 23:32（UTC+8）

审核对象：[main@2dbbcbf](https://github.com/z1010223zero-pixel/mcp-context-shield/commit/2dbbcbf89edf2479d3351a3e5f29f3ba408e4b65)，完整 SHA `2dbbcbf89edf2479d3351a3e5f29f3ba408e4b65`；独立模型 GPT-6.2 Astra Ultra。向前 2、落后 0，6 文件；基础保护及审计链核实。[精确 CI 52323790012/job161824915220](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/52323790012/job/161824915220) Temurin21，24 core+1 SDK+13 subprocess+4 CLI+1 eval=43/43，零跳过，shaded JAR 打包成功。未本地重跑、未进行攻击或负载试验。

- CS001/002/005/007 原范围维持 VERIFIED，#2 closed。
- **CS-003 · P1 · PARTIAL/OPEN**（[#1](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/1)）：畸形/转义字段及合成片段级摘要、缓存读取、检索、统计验证已改善并通过。剩余正常数据保真：完整合法普通字段不能被误判成不完整值，保守处理不得吞掉相邻非敏感业务证据。补对应正常/异常正反对照，保持行号与回溯。没有实测证据丢失或真实泄露，不公开未修复敏感细节。
- **CS-004 · P1 · PARTIAL/OPEN**（[#3](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/3)）：首次容量回收的失效归属、正常顺序复用与明确新代恢复已实质通过；完整容量饱和与后续恢复仍需保证安全代际，防止此前未完成的发现和新契约混接。补饱和、合法恢复和旧归属不发布的并发合成正反例，源码推演，未观察实际串链。
- **CS-006 · P2 · PARTIAL/OPEN**（[#4](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/4)）：当前截断占位不含部分正文，实际子进程通过所测跨行脱敏状态与下一条正常诊断恢复。被丢弃的完整逻辑行仍需保证任意边界状态变更得到正确、保守处理；补合成状态起止与限额边界、后续安全恢复正反例，未观察真实泄露或资源耗尽。

三个已有 Issue 已分别补充复验及防御性验收并回读，保持 OPEN，#2 closed。真实外部客户端、固定竞品公平对照、真实 Agent 诊断仍未测；不扩大自动化结论为全安全/发布。未修改开发分支。

## 审核记录 009 · 2026-12-29 01:31（UTC+8）

审核对象：[main@20894dc](https://github.com/z1010223zero-pixel/mcp-context-shield/commit/20894dcab5bb09550a6714c4e78c99535a0f7588)，完整 SHA `20894dcab5bb09550a6714c4e78c99535a0f7588`；独立模型 GPT-6.2 Astra Ultra。向前 2、落后 0，6 文件，基础保护与审计链核实。[精确 CI 52341500165/job161885740455](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/52341500165/job/161885740455) checkout 一致，JDK21，26 core+1 SDK+14 subprocess+4 CLI+1 eval=46/46，无失败/跳过。未本地重跑或做攻击/负载试验。

- **CS-004 · VERIFIED（原容量饱和/恢复及在途契约门槛）**，关联 [#3](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/3)：McpProtocolHandler:627–654 锁内建立新代并清理旧所有权，ProtocolAndSecurityTest:1442–1488 真饱和、旧在途结果不能覆盖、恢复合法多页发现均通过。按原限定门槛补评并关闭 #3；不是所有外部客户端验收。
- **CS-003 · P1 · PARTIAL/OPEN**（[#1](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/1)）：合法完整的普通字段及相邻正文保真和合成摘要/按行读取通过。仍需补充部分编码单元处截断的不完整值测试，兼顾合法字段及相邻证据保真，各输出边界使用合成正反对照。未观察真实泄露或证据丢失，不公开未修复细节。
- **CS-006 · P2 · PARTIAL/OPEN**（[#4](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/4)）：真实子进程测试覆盖丢弃尾部的状态起止/再进入及无正文占位、后续安全诊断恢复。剩余分块一致性：同一逻辑行的状态不应受分块位置影响，明确识别长度上限和保守策略；补不同分割、完整/未完成状态、下一行恢复正反对照。未观察实际泄露或资源耗尽。
- CS001/002/005/007 维持限定 VERIFIED，#2 closed。#1/4 已补防御性验收并保持 OPEN，#2/3 closed。真实外部客户、同预算公平竞品对照、真实 Agent 诊断仍未验收。

本轮仅更新独立审计文档和已有 Issue，未改开发分支。

## 审核记录 010 · 2026-12-29 03:31（UTC+8）

审核对象：[main@1d9a73e](https://github.com/z1010223zero-pixel/mcp-context-shield/commit/1d9a73e7870905a8621978930fa17fc0a56701fb)，完整 SHA `1d9a73e7870905a8621978930fa17fc0a56701fb`；独立模型 GPT-6.2 Astra Ultra。向前2、落后0，5 文件；保护和审计链核实。[精确 CI 52360738533/job161951754210](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/52360738533/job/161951754210) exact checkout，JDK21，28 core+1 SDK+15 subprocess+4 CLI+1 eval=49/49，零失败/跳过，shaded JAR 成功。未本地重跑或攻防/负载测试。

- **CS-003 · P1 · PARTIAL/OPEN**（[#1](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/1)）：部分编码单元截断边界、合法普通完整字段和各所测出口正反对照实质通过。剩余严格脱敏覆盖的一致性：相同敏感字段在结构化值、编码前后及嵌套文本表示应有相同安全边界，不能以结构化路径推导全文本覆盖。补合成正常/截断及受影响出口的保真回归。未观察实际泄露，不公开未修复触发细节。
- **CS-006 · P2 · PARTIAL/OPEN**（[#4](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/4)）：明确识别长度、有界 overlap、真实行尾处理、普通切分和下一行恢复已由 core 与实际子进程测试覆盖。相邻多次状态变更的整行与不同分割解析仍需一致，不仅核对最终状态，亦需中间状态及下一行安全/普通证据保真回归。源码路径判断，未观察实际泄露或耗尽。
- CS001/002/004/005/007 原范围维持 VERIFIED，#2/3 closed；#1/4 已补验收评论并保留 OPEN。真实外部客户端、固定公平竞品/同预算与实际 Agent 诊断仍未验；不作发布或全安全结论。

本轮仅更新独立审计文档与既有 Issue。


## 审核记录 011 · 2026-12-29 05:30（UTC+8）

审核对象：[main@a312c0a](https://github.com/z1010223zero-pixel/mcp-context-shield/commit/a312c0a19ef11cc68fcee61641d0e1798051de77)，完整 SHA `a312c0a19ef11cc68fcee61641d0e1798051de77`；独立模型 GPT-6.2 Astra Ultra。向前2、落后0，4文件；基础保护与审计链核实。[精确 CI 52383060302/job162028258664](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/52383060302/job/162028258664) checkout 一致，JDK21 30 core+1 SDK+16 subprocess+4 CLI+1 eval=52/52，零失败/跳过，package 成功。未本地重跑或进行生产负载测试。

- **CS-006 · VERIFIED（#4）**：ProtocolAndSecurityTest:1741–1821 以独立期望检查11种切分下的有序中间状态、行号、最终状态、下一行证据；StdioSubprocessIntegrationTest:1259–1305 真实上游子进程验证超长行抑制、有界诊断与安全/普通后续证据恢复。限定原边界通过，非任意输入或 OS I/O 保证。[复验评论](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/4#issuecomment-8164903086) 已读回并关闭 #4。
- **CS-003 · P1 · PARTIAL/OPEN（#1）**：共享字段范围及同一标量的结构化/编码/嵌套文本表示、摘要和证据读取保真获补证（ProtocolAndSecurityTest:1653–1738）。仍需验证受保护复合字段在不同表示中的一致性，补对象/数组、正常相邻字段、代表性严格出口的合成差分测试；未支持的形状须有保守明确边界。未观察到真实泄露，详细未修复条件不公开。[补充验收](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/1#issuecomment-8164902184) 已读回，#1 保留 OPEN。
- CS001/002/004/005/007维持原限定 VERIFIED，#2/3 closed。真实外部客户端、公平固定竞品/同预算与实际 Agent 诊断仍未验收。

本轮仅维护独立审计文档与既有 Issue。


## 审核记录 012 · 2026-12-29 06:29（UTC+8）

审核对象：[main@09e8008](https://github.com/z1010223zero-pixel/mcp-context-shield/commit/09e80083dc3f10a6496cebec673222abf017977c)，完整 SHA `09e80083dc3f10a6496cebec673222abf017977c`；独立模型 GPT-6.2 Astra Ultra。向前2、落后0，3文件；基础保护与审计链核实。[精确 CI 52395196185/job162069512307](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/52395196185/job/162069512307) exact checkout，JDK21 31 core+1 SDK+16 subprocess+4 CLI+1 eval=53/53，零失败/跳过，package 成功。未本地重跑。

- **CS-003 · P1 · PARTIAL/OPEN（#1）**：ProtocolAndSecurityTest:1825–1872 六种复合表示及普通相邻证据，:1874–1909 不完整/深度/异常形状的保守处理，:1911–1958 摘要、证据取回、错误、元数据通过。实际连续诊断子进程的跨记录状态仍需独立验收：整体文本与单记录 helper 不代表实际多记录严格出口。用合成数据验证多行复合表示、一致保护、有界处理和后续普通证据恢复，超限或不支持形状保守明确。无实际泄露证据，不公开具体未修复输入。[补充验收评论](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/1#issuecomment-8166392379) 已精确回读，#1 open。
- CS001/002/004/005/006/007原范围维持 VERIFIED，#2/3/4 closed。真实外部客户端、固定公平竞品/同预算及实际 Agent 诊断仍未验收。

本轮只维护独立审计文档和既有 Issue。


## 审核记录 013 · 2026-12-29 08:30（UTC+8）

审核对象：[main@bf2a75f](https://github.com/z1010223zero-pixel/mcp-context-shield/commit/bf2a75f1eb433adfe28023c1331ab4520748df3d)，完整 SHA `bf2a75f1eb433adfe28023c1331ab4520748df3d`；独立模型 GPT-6.2 Astra Ultra。向前2、落后0，5文件；基础保护与审计链核实。[精确 CI 52410683022/job162121696168](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/52410683022/job/162121696168) exact checkout，Temurin21 32 core+1 SDK+18 subprocess+4 CLI+1 eval=56/56，零失败/跳过，package成功。未本地重跑。

- **CS-003 · VERIFIED（#1 原严格脱敏门槛）**：RedactionEngine:288–373,414–479,494–665 保留有界跨记录复合状态（深度32、65536字符），正常支持形状闭合才恢复普通证据。ProtocolAndSecurityTest:1970–2033 检查7种分块及状态；StdioSubprocessIntegrationTest:1310–1405 实际合成子进程持续 stderr/非正规 stdout 两出口保护、相邻安全诊断恢复、超长行与 MCP 响应保真；:1410–1499 三类超限/不确定输入明确保守抑制，不保证其自动恢复。六种复合表示及各所测出口前轮验收维持。[复验评论](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/1#issuecomment-8169202433) 已读回，并关闭 #1。非真实数据、任意输入或生产环境零泄露保证。
- CS006/#4 先前11种分块、中间状态、多次状态变化和真实子进程恢复回归仍全绿，保持 closed。CS001/002/004/005/007 原限定 VERIFIED，#2/3 closed。四个已跟踪 Issue 均关闭。
- 不等于产品发布验收：真实外部客户端接入、公平固定竞品/同预算与实际 Agent 诊断仍待验。

本轮仅维护独立审计文档及既有 Issue。


## 审核记录 014 · 2026-12-29 09:30（UTC+8）

审核对象：[main@4413a4f](https://github.com/z1010223zero-pixel/mcp-context-shield/commit/4413a4fc9e70e44f9e8fa0db405e3c9910d77878)，完整 SHA `4413a4fc9e70e44f9e8fa0db405e3c9910d77878`；独立模型 GPT-6.2 Astra Ultra。向前2、落后0，4个文档；基础保护与审计链核实。[精确 CI 52425083027/job162170466828](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/52425083027/job/162170466828) exact checkout，Temurin21 32 core+1 SDK+18 subprocess+4 CLI+1 eval=56/56，零失败/跳过，package成功。CI artifact=0，未执行外部模型/客户端或本地重跑。

- **Stage 1 · PARTIAL / 开发者报告已收到，尚非独立验收**：[STAGE1_VALIDATION_REPORT.md](https://github.com/z1010223zero-pixel/mcp-context-shield/blob/4413a4fc9e70e44f9e8fa0db405e3c9910d77878/docs/STAGE1_VALIDATION_REPORT.md) 标明实测基线4e401d82aca0777f65c72742395081bf268b7a81，与当前HEAD相差3个文档。具有实质价值的报告：固定真实竞品0.2.2、相同4096字节阈值及3200/6000字符预览，两种预算；10组合成样本；30次模型调用的三组10/10诊断结果与行号4/8、2/8、1/8；Classic OpenCode单案例多轮工具序列、Inspector Classic 以及外部脚本 Modern 探针。后者不是成熟外部 Modern 客户端。以上为作者实测报告，本轮只核对文档和固定CI，不能给出独立重跑结论。
- **CS-008 · P2 · OPEN（外部评测可追溯及验收口径）**：报告第20–30行 RawTok 逐项相加为143,298而非143,398，Shield 7,012、竞品9,040/16,040可复算；第42–56行25.4%为 prompt 节省，prompt+completion 为13,703 vs 17,526（少21.8%），raw为229,767（少94.0%）。确定性检索生成的 Shield 输入包与竞品初始预览的30次模型调用是准备好证据的一次诊断，不能当作三组同预算自主 Agent 检索/优化比较；仅报告一项OpenCode自主多轮。补合成逐案例原始计数/打分与标记可核对的脱敏证据、固定制品哈希、版本、可复用驱动（无密钥）、各组一致的检索预算与全轮统计，明确离线估算、一次调用和实际 Agent 的区别；若保留现有方法，限定结论而不是泛化 Stage 1 CLOSED。没有独立执行凭证的公开报告不等于无效，不能宣称已复现。
- 原 CS001–007范围维持 VERIFIED，#1–4 closed；本轮没有生产代码改动，不重开旧问题。不把研发自报阶段结论或 CI 绿灯当作公开发布批准。

仅维护独立审计文档。

## 外部意见独立复核 · 2026-12-29（UTC+8）

本次针对外部意见的单点源码核验：main `63d0c5493d6c83057220e89c433bfce67446d066`，[精确 CI](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/52427638108) 成功；不是该 SHA 的完整产品审计。
- **CS-009 · P2 · OPEN**：[ #5 stdio 关停接纳与终态](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/5)，受控并发下冻结新接纳、保证已接纳请求在传输可写时恰一终态，不自动重试、无遗留。另补超长异常诊断行保护关闭读端的运维行为说明，不能断言正常短行导致退出。
- **CS-010 · P2 · OPEN**：[ #6 在途请求关联和资源边界](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/6)，定义双向独立关联、异常标识和容量满额处理，保留原分页链/正常并发、不遗留记录。未观察 OOM 或真实泄露。
- #1–4 保持关闭；旧验收范围仍有效。CS008 作者提交新评测证据待独立复核；未运行新增并发用例或外部评测，不以作者 ready 标记当验收。

## 审核记录 015 · 2026-12-29 10:30（UTC+8）

审核对象：[main@63d0c54](https://github.com/z1010223zero-pixel/mcp-context-shield/commit/63d0c5493d6c83057220e89c433bfce67446d066)，完整 SHA `63d0c5493d6c83057220e89c433bfce67446d066`；独立模型 GPT-6.2 Astra Ultra。相对上次完整4413a4f向前2、落后0，4文档/2评测脚本；基础保护及审计链核实。[精确 CI 52427638108/job162178974515](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/52427638108/job/162178974515) exact checkout，Temurin21 32 core+4 CLI+1 SDK+18 subprocess+1 eval=56/56，0失败/跳过。CI不运行这两个新增外部评测驱动；未执行外部调用或本地仓库脚本。

- **CS-008 · P2 · PARTIAL（报告口径及算数修正，驱动可复现仍阻断）**：报告明确区分作者运行的真实二进制估算、预制输入单次模型诊断、独立外部客户端单例；逐行 RawTok143298、Shield7012、竞品9040/16040，以及 prompt227915/15792/11783 可复算；总计229767/17526/13703与94.0%/21.8%节省一致。将旧自报当作可供审阅的作者证据，不等于独立执行。
- [stage1_head_to_head.py:169–179](https://github.com/z1010223zero-pixel/mcp-context-shield/blob/63d0c5493d6c83057220e89c433bfce67446d066/eval/stage1_head_to_head.py#L169-L179) 启动实际 JAR 传入的两个配置参数不属于 [ShieldStdioMain.java:39–53](https://github.com/z1010223zero-pixel/mcp-context-shield/blob/63d0c5493d6c83057220e89c433bfce67446d066/shield-stdio/src/main/java/io/github/mcpshield/stdio/ShieldStdioMain.java#L39-L53) 支持入口；根据源码会因未知参数退出，而非完成握手。驱动要求外部 fixture JSON 与 upstream server，仓内尚缺同一数据导出/配套入口。补真实 CLI 使用标准配置、固定合成夹具/上游生成器、版本哈希、无需外部 API 的握手/调用冒烟、带超时与结束检查、可回放结果与错误检测。这不证明作者此前运行未发生。
- [stage1_llm_eval.py:103–145](https://github.com/z1010223zero-pixel/mcp-context-shield/blob/63d0c5493d6c83057220e89c433bfce67446d066/eval/stage1_llm_eval.py#L103-L145) 给模型的案例标识含诊断含义，且产出的汇总没有根因正确性评分；报告10/10是作者结论，不能由该脚本独立证明盲测。改无意义 ID、truth/评分与模型输入分离，明确正确性标准、去敏逐例模型输出评分和实际计量；无需在 CI 调用付费模型。报告已诚实注明预组包非同等自治检索。p95、全轮统一预算/双方相同机会、无孤儿进程实际回执及成熟第三方 Modern 客户端仍未闭合；Stage1 不作独立发布批准。
- #1–4、CS001–007维持原限定 VERIFIED；#5/6、CS009/010今日新登记，Java运行代码未变，仍 OPEN；不重开旧问题、不重复建立新 Issue。

本轮仅维护独立审计文档。

## 审核记录 016 · 2026-12-29 11:31（UTC+8）

审核对象：[main@ba0a8c5](https://github.com/z1010223zero-pixel/mcp-context-shield/commit/ba0a8c5a2960893ed6ef606803e5c7563f54a5e8)，完整 SHA `ba0a8c5a2960893ed6ef606803e5c7563f54a5e8`；独立模型 GPT-6.2 Astra Ultra。向前2、落后0，13文件；可信审计链与基础保护核实。[CI 52435893077/job162206760242](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/52435893077/job/162206760242) exact checkout，JDK21 34 core+24 stdio（1 SDK、19集成、4 CLI）+1 eval=59/59，零失败/跳过。CI只运行 Maven/打包，未运行新增 Python smoke/self-test；未独立执行仓库或付费模型。

- **CS-009 · PARTIAL / [#5](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/5) OPEN**：Handler统一 lifecycleLock freeze/drain、runner虚拟接纳冻结、真实子进程崩溃测试有改善；README补诊断超长行 cap 说明。StdioSubprocessIntegrationTest:1540–1580 校验 ids1–4，晚到id5可能未被接纳；仍须覆盖已接纳本地任务在关停时的准确结果语义（runner:496–500 使用不适合已接纳的错误描述）和前置写/关流在上游存活但不消费时的有界结束（:447–450,479–483）。源码推演非观察卡死；[补充评论](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/5#issuecomment-8173057407)。
- **CS-010 · PARTIAL / [#6](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/6) OPEN**：普通上游客户端请求验证、容量、分页、移除不必要的反向表，ProtocolAndSecurityTest:2037–2126 回归通过；但 runner:397–443与Handler:339–345,395–405 两类同方向在途接纳约束仍需一致，补两种接纳顺序的异常重复ID负例、原关联和合法反向同ID不受影响。[补充评论](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/6#issuecomment-8173058123)。未观察真实泄露/耗尽。
- **CS-008 · PARTIAL**：已改标准CLI配置、fixture导出器/合成服务、盲ID、分离评分及离线驱动。作者报告 smoke/self-test有价值，旧30调用表明确未使用新盲测重跑。仍需离线可重复回执且 CI 运行，head_to_head:287,313–352 / llm_eval:123–148 缺唯一十样本及固定预期清单校验，空数据可能产生0/0假绿；llm_eval:48–67 的 bool 强转换与任一关键词命中（通用词可跨不同根因）无法独立证明正确诊断，expected_verdict未用于评分。补严格类型/判分、错误根因负对照、固定完整数据和结果、校验数据哈希与无敏感输出、实际子孙进程终态。p95、对手与Shield同等预算多轮检索、成熟第三方Modern仍待；单次预制材料报告不等于公平自治评测/发布批准。
- #1–4、CS001–007维持原限定 VERIFIED，不重开旧范围；无新建其他Issue。

本轮仅维护独立审计文档和授权Issue。

## 审核记录 017 · 2026-12-29 13:30（UTC+8）

审核对象：[main@a644d1e](https://github.com/z1010223zero-pixel/mcp-context-shield/commit/a644d1e7fef294f07032b4f490455e433e430a52)，完整 SHA `a644d1e7fef294f07032b4f490455e433e430a52`；独立模型 GPT-6.2 Astra Ultra。相对上轮向前2、落后0，8文件；基础保护和审计链一致。[精确 CI 52453109523/job162263735597](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/52453109523/job/162263735597) Temurin21，core35+stdio26+eval1=62/62，零失败/跳过。新增Python编译、固定10样本导出、离线smoke及self-test成功（0模型API调用）；估算raw143298、Shield10725、召回10/10、合成标记0、平均114.28ms/p95 291.67ms、进程组clean。非外部模型盲测计费或代理单次开销。独立源码与CI核查，未运行仓库代码。

- **CS-009 · PARTIAL / [#5](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/5) OPEN**：Runner:459–488,500–521 异步关流及已接纳任务的不确定终态；IntegrationTest:1584–1664 门闩和单终态对照有效。:1668–1699 不消费上游用例仍缺可靠证明，生成脚本换行转义可能使子进程提前退出；单小请求不能形成确定背压，吞异常且只断言线程退出。补子进程存活/就绪、写入已阻塞、独立关停触发、准确终态与进程退出期限，排除脚本提前失败。[补充评论](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/5#issuecomment-8175509480)回读。未实际观察挂起。
- **CS-010 · VERIFIED / [#6](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/6) CLOSED**：Handler:316–343,418–456统一接纳、ID与容量；ProtocolAndSecurityTest:2165–2239 两类先后、共享容量2、反方向同ID、复用恢复控制；Runner:397–439 主stdio释放。原范围达到验收，[结案评论](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/6#issuecomment-8175508952)及状态回读一致。非任意并发/恶意输入通用保证。
- **CS-008 · PARTIAL**：CI首次实际执行离线烟测和严格类型/固定10样本/错误根因离线负对照；head_to_head:66–102、llm_eval:59–79 当前摘要仅绑定ID和原始内容，需将独立固定预期/标签/行号/各对照输入一并绑定；llm_eval:113–128 verdict仅非空、全关键词仍非独立根因评分，:110,136 模型文本截断不等于脱敏。需独立答案判据及错误归因负例，审查可公开输出，公平同等检索预算与成熟第三方Modern客户端验证。旧30调用不等于新盲测实跑，离线召回10/10不等于诊断准确率。
- #1–4、CS001–007维持原限定 VERIFIED。未新建其他Issue、不批准发布或扩张阶段。

本轮仅维护独立审计文档及授权Issue。

## 审核记录 018 · 2026-12-29 14:30（UTC+8）

审核对象：[main@b4d604d](https://github.com/z1010223zero-pixel/mcp-context-shield/commit/b4d604d08b5b2f6ddc0df5c51aaa0fea89e8c98b)，完整 SHA `b4d604d08b5b2f6ddc0df5c51aaa0fea89e8c98b`；独立模型 GPT-6.2 Astra Ultra。相对上轮向前2、落后0，5文件；基础保护及审计链一致。[精确 CI 52458632097/job162281864318](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/52458632097/job/162281864318) Temurin21，core35+stdio26+eval1=62/62、零跳过。Python smoke/self-test 10样本、Shield估算10725、召回10/10、合成标记0、p95 174.63ms、进程组clean、0 API。未独立运行代码，不把离线召回当模型准确率。

- **CS-009 · PARTIAL / [#5](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/5) OPEN**：IntegrationTest:1668–1715 真实PID就绪与存活、脚本错误修复，1717–1746新增持续写入，1749–1786独立触发/异常/子进程终止/ID1恰一次终态均改善。尚缺确定写入实际堵塞的断言：达下限等待的超时未检查、feeder异常吞掉与未完成标志并非充分证据；:1752–1762截止后先关闭客户端才判断退出，清理可能混入被测路径。要求触发前明确写入进入未返回、稳定背压及异常显式失败，触发后在任何清理前断言原因/限时退出及终态，清理finally。[补充评论](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/5#issuecomment-8176783208)回读。非实际观测挂起。
- **CS-008 · PARTIAL**：llm_eval:91–148 将预期类别、行号、合成标记、三臂数据纳入摘要，:277–292旧摘要变异负例；:151–217闭集类别及全关键词，:313–340错类/泛词与主动脱敏，实质改善。摘要仍需外部独立冻结参考而非输入自证；正确类别并含关键词但诊断归错因或否认仍可能误评分，verdict非空不足；行准确性独立计。补固定独立基准、明确 verdict 与诊断一致性负对照、实际新盲测、同等检索预算与成熟第三方Modern。现CI仅离线评测。
- #1–4/6、CS001–007/010维持原限定VERIFIED，不重开已有结案。无新Issue、无发布批准。

本轮仅维护独立审计文档及授权Issue。

## 审核记录 019 · 2026-12-29 15:30（UTC+8）

审核对象：[main@2ec245f](https://github.com/z1010223zero-pixel/mcp-context-shield/commit/2ec245fc36b60ede5fbb238b902bc73f51dce741)，完整 SHA `2ec245fc36b60ede5fbb238b902bc73f51dce741`；独立模型 GPT-6.2 Astra Ultra。相对上轮向前2、落后0，5文件；基础保护与审计链一致。[精确 CI 52468777645/job162315139834](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/52468777645/job/162315139834) Temurin21，core35+stdio26+eval1=62/62、零失败或跳过，真实子进程21/21。离线实际JAR smoke：10/10、合成标记0、Shield估算10725、p95 173.01ms、进程组clean；self-test 0 API。仅独立源码及原CI核查，未运行仓库代码。

- **CS-009 · VERIFIED / [#5](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/5) CLOSED**：StdioSubprocessIntegrationTest:1668–1840 要求真实PID就绪/存活、≥16帧flush、feeder存活且写入中保持计数稳定≥200ms、触发前无异常。独立超长帧触发后在任何客户端清理前5秒内runner退出、无未捕获异常、子进程结束、ID1恰1次-32099且原因匹配；清理finally。原确定合成背压有界关停门槛通过，[结案评论](https://github.com/z1010223zero-pixel/mcp-context-shield/issues/5#issuecomment-8178123344)与状态回读一致。非内核阻塞栈直接测量、任意并发或所有平台保证。
- **CS-008 · PARTIAL（离线修复通过）**：canonical_dataset_sha256 固定基准由双路径检查，能拒绝自洽但改动夹具；三臂摘要、闭集类别、否定措辞与±2行负对照、主动脱敏CI通过。score_prediction:200–227仍是有限词汇/否定短语的确定性评分代理，不能替代独立语义判分；同时可能遗漏不同措辞或误伤合理鉴别诊断。旧真实模型报告不等于新固定夹具下的自治、等预算多轮三臂对照；10/10离线召回不是实际诊断准确率。真实新盲测及成熟第三方Modern仍待，须固定实际工具事件、总用量、准确性及等预算检索，不凭离线指标发布。
- **#1–6全部CLOSED**，CS001–007/009/010按原限定VERIFIED；未新建Issue，未批准发布或更大范围。

本轮仅维护独立审计文档及授权Issue。


## 审核记录 021 · 2027-01-01（UTC+8） — Stage 2 JVM extractors

审核对象：main `79fad7c1d3bb08005aa235544b57cc0fb0d9207a`（相对 `3b222d9dc5c9920a9de1c57b6478dc357ef5c368` 向前2、落后0，5文件）；独立模型 GPT-6.2 Astra Ultra。 [CI 53063815443/job164314917616](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/53063815443/job/164314917616) Temurin21，core40+stdio26+eval2=68/68，零失败/跳过，21/21 stdio子进程、5个新增压缩器测试、4个Stage2合成样本均通过。新增样本含3个正例/1个不足证据负例；测试检验 exact redacted L-anchor/实际缓存片段、模拟凭据检索0命中、含1–2次固定规则盲取片段的估算Token节省≥90%。四例使用同一前后各300行低暂停噪声构造（FaultFixtures:36–78、ComparativeEvalTest:141–195），不代表一般生产分布。Python Stage1仍10/10、p95 195.56ms、进程组clean、0 API；非四个新样本的真实模型盲测。未独立执行仓库代码或第三方客户端；以下为静态复核和合成反例设计。

- **CS-011 P1 OPEN — bounded summary.** JvmLogCompressor:96–132,153–178 新增分类锚点保存全部匹配并以完整行输出，而 McpProtocolHandler:972–991 无独立摘要预算；ShieldConfig:21–45 输入触发阈值/缓存容量不等于输出预算，StdioProxyRunner:324–340,550–554 输入有界读取不限制返回摘要。密集重复故障证据或长行可使编号摘要比源文本更长，违反压缩目标；这是静态设计风险，并非已观察到生产事故。现有密集测试只覆盖最长8个GC暂停（JvmLogCompressorTest:36–46）。要求显式 UTF-8 总预算，确定性去重/计数、优先关键证据、标明省略、可核行锚点；覆盖大量重复、独特长行、缓存不可用、拒绝/降级时不宣称可读句柄。确保完整性限制与压缩目标可同时验收。
- **CS-012 P2 OPEN — startup evidence attribution.** JvmLogCompressor:95–132,354–375 用全局 startup/rootCause/oom 处理整个输入，后续不同事件的 Caused by 可影响较早启动事件的证据不足判断；反向也可覆盖先前有效根因。TRUNCATED:51–52,98 将任意异常正文中的 truncated 字样视作截断，不能可靠区分真实缺失。按事件/因果链边界保守归属，不能合并无关证据；测试单链正控、跨事件正反排序、真实截断与异常正文中的同名词，明确未知而非推断根因。没有实测误诊。
- **CS-013 P2 OPEN — GC duration attribution.** JvmLogCompressor:40–43,139–150 取事件名称之后首个时长，而非格式确定的事件总时长。包含多个时长的 legacy GC 嵌套记录可因子阶段时长较短而漏掉实际超过500ms的整次暂停，并影响top8排序。仅支持可判定格式并记录精确来源，不能确定则标 unknown；加入外层/子阶段时长不同的正负例、边界500/500.001ms与排序、真实旧版和新版HotSpot文本。无独立执行证明。
- **CS-008 PARTIAL**：Stage2新增离线证据回收/预算断言为实际改善，不能替代同任务同预算三臂真实盲测、真实第三方Modern客户端及各轮次usage覆盖。CS001–007/009/010与#1–6维持原限定VERIFIED/CLOSED；本轮未新增或重开Issue。


## 审核记录 022 · 2027-01-01（UTC+8） — Stage 2 fixes

审核对象：main `92ed4b6c15e9d74d28555a70619bbfa870480a62`（相对Audit021向前2、落后0，8文件）；独立模型 GPT-6.2 Astra Ultra。[CI 53082254719/job164374527502](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/53082254719/job/164374527502) Temurin21，49 core+26 stdio+2 eval=77/77、零失败/跳过，13 compressor、36 protocol/security、21 subprocess；离线原10+新4样本继续通过，Stage2估算含盲取486/458/462/504，四个固定合成输入。Python Stage1 10/10，p95 340.97ms，进程组clean，0 API；单次环境数据不证明性能回归。未运行代码。

- **CS-011 · P1 bounded-size gate VERIFIED；剩余 P2 PARTIAL**：ShieldConfig:21–39新增maxSummaryBytes（最小512，默认8192）；McpProtocolHandler:975–991默认大响应的预算也小于已脱敏源字节数；JvmLogCompressor:773–988总体UTF-8硬限制与缓存状态。JvmLogCompressorTest:94–151及ProtocolAndSecurityTest:2243–2316覆盖重复计数、独特多字节长行、真实handler响应缓存/超容量、严格字节上限，原大输出P1已修。剩余证据保真问题：JvmLogCompressor:321–325,343–347,667,687先将单例关键证据标为emittedInStack；:848–856若整个长业务栈不入预算则丢整链，原本足以容纳的根因锚点也丢失。:352–407可只写section标题而遗漏计数通知；:815–972 anyBudgetOmission只赋值未最终使用，:977–988只在总量超限才fallback。最小合法预算512下，缓存成功且重复OOM日志仅有约35字节body空间时，标题可容纳、证据及省略说明均不可容纳；最终仍在预算内且缺遗漏标记。要求至少通用省略/不可恢复说明始终保留、实际成功加入输出才标emitted、优先根因行而非整栈原子丢弃；补512B cached/uncached及超长业务链正负例。静态推导，非已观察故障。
- **CS-012 P2 PARTIAL**：JvmLogCompressor:214–299的新链状态及:77–82结构截断匹配，通过JvmLogCompressorTest:155–211原正反跨普通记录、SQL Data truncated与真实截断对照。仍有连贯的两个顶层独立带时间戳BeanCreationException：第一条缺少内因，第二条有Caused by。:225与:253–265仅在上一链已经有具体cause才为新顶层bean切链，前一未解链可借第二条根因。需要两个相邻独立事件正反排列/上一未解计数保持，明确区分同一连续stack中包装原因与新记录；保持真正同一链正控。
- **CS-013 P2 PARTIAL（原时长选择修复通过）**：JvmLogCompressor:501–567读取Legacy外层括号尾部时长、Modern统一尾部唯一时长，未确定标unknown；Test:215–257覆盖子阶段120ms/外层780ms、用户CPU时间1.8s/外层450ms、500/500.001ms与多时长歧义，原错误通过有限合成门槛。仍需真实成对HotSpot日志：:194–211,536–557会把正常 `[gc,start]` 的无时长开始行计入unknown事件、随后同一GC结束行另计正常；开始行不等于总时长未知的完成事件。加入同GC ID start/end、缺失结束与完成unknown的对照并分别计数；实际旧/新版冻结采集验收仍未独立执行。

CS008仍PARTIAL，#1–6 CLOSED与其他旧问题限定VERIFIED不变。仅维护审计文档，未新增Issue、执行API/项目脚本、发布或批准整体Stage2。


## 审核记录 023 · 2027-01-01（UTC+8） — remaining gates and Stage 2 extractors

审核对象：main `5813b1797dd288f065e2a9024dec725d28c2e94f`。先独立审查 `a2e6822c44547e608a9c1bfde6be4c510b529d95`（相对Audit022 +7/-0，9文件），[CI 53088298101/job164393720033](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/53088298101/job/164393720033) 90/90；写前HEAD检查发现main更新，停止旧结果写入，补审新提交（+2/-0，5文件，压缩器未变）。独立模型 GPT-6.2 Astra Ultra。[最新CI 53088669430/job164394894998](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/53088669430) Temurin21，core73（26 compressor+36 protocol/security+8 redaction+3 budget）+stdio26+eval2=101/101，零失败/跳过，21/21子进程。Stage1离线10/10、p95 294.66ms、进程组clean、0 API；Stage2 8组固定合成样本（含新增死锁、HTTP级联、endpoint脱敏及partial deadlock负控）全部通过，40/40有限合成证据行，含固定盲取的估算112,097→3,621（96.77%）。固定fixture不是生产分布或实际模型准确率。新增8项脱敏测试覆盖合成输入、缓存/检索、跨行处理和JSON输出场景；3项预算测试覆盖UTF-8/CRLF边界、重复计数与9档预算x缓存状态，有限测试通过不代表实际零泄漏。未观察实际凭据暴露，未独立执行代码或第三方客户端/模型。

- **CS-011 · 原P1字节上限 VERIFIED；余P2 PARTIAL**：JvmLogCompressorTest:433–488新增512B缓存/超容遗漏说明与长OOM/普通根因保留，原单链反例通过。仍有混合段竞争：JvmLogCompressor:1102–1115在实际输出前根据初始可用预算预测链可放入，提前将singleton根因标为emittedInStack；1118–1189后续其它提取段消耗预算，1191–1222才实际选链。合成1024B预算，短OOM+一条业务frame以及80条有效GC高暂停日志；源码分支及ASCII长度独立计算，初始链可容、GC段后空间不足compact chain，已有GC省略标记不触发compact替代，OOM锚可能消失。硬上限未被破坏。最新Stage2BudgetTest:16–86不覆盖混合竞争。要求根因锚实际输出后才抑制或先保留最小关键锚；混合OOM+GC/HTTP、多个链在前、缓存回读；省略状态独立于正文词语。静态推演，未运行。
- **CS-012 P2 VERIFIED（原时间戳独立启动事件边界）**：JvmLogCompressor:248–295对新记录结束前链并保持未解计数；Test:490–519相邻独立正反顺序与真正连续包装链，原SQL/截断对照仍绿。不保证任意无结构/跨进程日志归因。
- **CS-013 P2 VERIFIED（原外层时长及单源同ID配对的合成门槛）**：JvmLogCompressor:215–244,330–333,790–815区分unified-start、已完成未知和未关闭开始；Test:523–549分别检验完整paired及混合missing/unknown，原legacy外层与统一唯一尾时长正负仍绿。只按GC ID匹配，不证明多JVM或日志混合身份；真实旧/新版HotSpot采集仍待独立测试。最新COMPRESSOR_TUNING:17–20和EXTRACTOR_CONTRACTS:15–23已正确同步总时长规则。
- **CS-014 P2 OPEN — downstream event ownership.** JvmLogCompressor:703–740 的6行邻近窗口不随独立时间戳记录清零；另一事件的Caused by可被当作前一孤立HTTP 503/timeout证据，1042–1046的全局concrete/business判断可消掉不足提示。最新EXTRACTOR_CONTRACTS:48–56已明确邻近不证明请求身份，这是合理边界，但不足提示仍需按记录/链归属。补孤立网关症状后紧邻无关异常负控及同一连续调用链正控，保留邻近证据但不可借用原因消除不确定性。未观察实际误诊。死锁节按文档仅保留JVM报告和参与者证据，不独立验证等待图环。

CS008仍PARTIAL（真实同预算三臂/真实Modern客户端/usage），#1–6继续CLOSED。仅维护文档、不创建Issue或发布，不批准整体Stage2。


## 审核记录 024 · 2027-01-01（UTC+8） — preview release and CI regression gate

审核对象：main `2361fbdfcbb0c94d7a6449eeff1b79ec49b6eab3`（相对023 +2/-0，仅README与两份示例配置，生产/测试源码未改）。独立模型 GPT-6.2 Astra Ultra。[CI 53091889503/job164405061823](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/53091889503/job/164405061823) **FAILURE**：Temurin21 core73/73，stdio25/26（21 subprocess和4 CLI通过），实际执行99、通过98、失败1；eval2未执行，shaded package与真实JAR Stage1 smoke均跳过。OfficialSdkClientE2eTest:131–156已通过真实Classic SDK握手、目录、summary含L43及提取句柄；:158–164的read_chunk返回未含期望L41，后续L43、search及stderr断言未执行。CI日志只显示断言false，不提供有界结果状态，不能确定该次是缓存错误、返回截断、句柄问题或其他原因。源码未改也不能直接证明是偶发无害。

[预发布 v0.1.0-preview](https://github.com/z1010223zero-pixel/mcp-context-shield/releases/tag/v0.1.0-preview) release506145032，annotated tag 17d2b49c5f675548cdcfeda5550cf920cdebd46d 指向本次SHA，发布05:02:57Z晚于该失败CI结束05:02:52Z。JAR981935028/6704826B metadata SHA256 749a45d3c194dc11ca34941cc3071dfedba51e8bb583dfb4bb04da6a966ce26b；sums981935044/104B metadata SHA256 3f83e3dee0a83b83efa8367976786f513cddb896c815367b79ce91a28284b01f。未独立下载/执行预发布附件，也无本SHA成功package smoke证据。README及release称Linux CI pass不适用于该tag。建议更正范围、待修复及新的全套验收通过后再发后续预览，不改写现有tag。

- **CS-015 P1 OPEN — generated evidence handle round-trip integrity.** 当前CI已证明官方Classic客户端的检索链不完整。静态核对生成句柄→缓存键→摘要最终隐私过滤→分页精确索引路径（EvidenceStore:194,207; JvmLogCompressor:1052; McpProtocolHandler:972–994,1069–1093）还发现一类合法生成句柄与输出过滤规则不相容的情况：呈现的句柄可能不同于保存的键，正常检索失败。此为明确静态可达功能缺陷、与CI失败相容，但没有当次返回值证据证明为唯一根因。应采用与过滤契约相容的opaque ID编码、注入确定性ID来源覆盖边界，不关闭或弱化对上游文本的隐私过滤；对完整summary回传精确ID、read_chunk无错误及原始行锚、search精确匹配做端到端回归，并单独验证TTL/容量/会话隔离。失败诊断只记录有限状态不记录原文。真实Classic链、全套测试、package及实际候选JAR smoke须重新实际通过。统计也应以最终输出字节为准而非过滤前字符串。未观察真实凭据泄漏。
- **CS-008 PARTIAL；CS-011余P2 PARTIAL；CS-014 P2 OPEN**：相关源码/测试均未改，维持原门槛。历史绿色5813b17 CI上的8组合成样本112097→3621（估算96.77%）包含固定read_chunk成本，40/40是指定证据行摘要与读取块匹配、8/8含6个正例与2个拒判负控，零泄漏仅内建合成标记。README现列9720为自制固定25行首尾基线（每组1215，未给真实竞品/模型检索机会），2个拒判样本的基线MISS按固定规则赋值，并不是模型误诊。不能外推实际账单/模型准确率/普适安全。两份示例配置仅模板，不能据此确认Claude/Cursor/OpenCode真实客户端或成熟Modern验证。历史CI通过不能替代本SHA验收。

CS012/013及旧#1–6限定结案不变。仅维护独立审计文档；本轮未执行代码、API、触发CI或修改发布。


## 审核记录 025 · 2027-01-01（UTC+8） — post-preview repairs

审核对象：main `c95faedd398f5bb8e63f97a31617fae139c449a6`（相对024 +2/-0，8文件），GPT-6.2 Astra Ultra独立复核。[CI53101394758/job164434968176](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/53101394758/job/164434968176) Temurin21：core76（28 compressor+37 protocol/security+8 redaction+3 budget）+stdio26（官方SDK E2E1+CLI4+subprocess21）+eval2=104/104，零失败/跳过；shaded package及真实构建JAR离线Stage1 smoke通过，10/10固定样本证据召回、估算143298→11229、合成泄漏0、p95 206.89ms、进程组clean、LLM self-test 0 API。Stage2 8/8合成，40/40固定摘要/读取锚，112097→3629估算96.76%（此前旧数据96.77%），非实际模型账单。当前[预发布](https://github.com/z1010223zero-pixel/mcp-context-shield/releases/tag/v0.1.0-preview)仍指向旧2361fbd，tag/资产元数据未改（JAR SHA256 749a45d3c194dc11ca34941cc3071dfedba51e8bb583dfb4bb04da6a966ce26b）；旧版失败CI不能由新版主干绿CI消除。

- **CS-015 P1 VERIFIED（主干，原生成句柄往返门槛）**：EvidenceStore:156–211生成80-bit SecureRandom、不与当前隐私规则冲突的opaque ID；McpProtocolHandler:978–994按最终过滤后的显示文本计量。ProtocolAndSecurityTest:2318起的独立旧式合成负控、10000新ID过滤兼容检查、注入固定ID的strict summary→read_chunk L41/L43→search L43、实际最终字节统计、不同会话拒绝和61s TTL到期均随CI通过；官方Classic SDK真实子进程也通过并先检查isError。eval/stage1_head_to_head.py:37,353接收新句柄，stage1_llm_eval.py:427消费前者JSON，无二次旧格式解析。原缺陷得到有限验证，未证明旧CI实际返回值的唯一根因、任意未来过滤规则或绝对零碰撞。此次是main验收，非旧发布附件或成熟Modern客户端验收。
- **CS-011 P2 PARTIAL**：Test:553–581原单个OOM+80 GC/1024B及含omitted普通正文/512B回归通过，根因预留机制改善原混合段路径，硬上限保持VERIFIED。仍有前置链争用：JvmLogCompressor:969–995,1036–1039保持全部原因行及原顺序，1147–1167只为有singleton的链预留及抑制其failure anchor，1248–1283释放池后从首链顺序渲染并可能提前break。普通长嵌套异常链在前（其compact文本也超过预算），空行后短独立OOM+业务帧；短OOM能够预留，但首长链使其无法到达，1285–1296,1440–1455已有省略提示也可能不进入compact fallback。静态反例，不声称本轮实测；补长普通链和短OOM两个顺序、混合候选及exact anchor回归，真正优先/保护已预留条目。
- **CS-014 P2 VERIFIED（原标准时间戳记录边界）**：JvmLogCompressor:719–732,738–779在新记录关闭前事件、重置状态，未解析事件计数及EOF进入1078–1083不足标记；Test:584–608前孤立503+后不相关时间戳异常负控、连续一链业务帧和原因正控随CI通过。邻近endpoint仅hints、不保证请求身份或非标准时间戳/交错线程归因，符合EXTRACTOR_CONTRACTS范围。
- **CS-008 PARTIAL**：新的真实JAR smoke是有限离线证据召回。stage1_head_to_head.py:211–217尚未检查result.isError；353–367无handle会跳过分页且召回合并summary/chunk；471–474仅按漏泄/召回门槛。不能单从10/10推导每次分页无错误；必需分页场景须明确验证句柄、isError、预期行及检索轮次。Java E2E才是本次明确分页/检索成功证据。真实等预算多轮模型/成熟Modern独立客户端仍待。其余旧#1–6和CS012/013保持限定结案。

仅维护审计文档，未执行项目代码/API、触发CI或发布。


## 审核记录 026 · 2027-01-01（UTC+8） — reserved evidence and concurrent isolation

审核对象：main `cf3edd482e72ec76e864cf5ad580f270b092fc47`（相对025向前4、落后0，7文件），GPT-6.2 Astra Ultra独立复核。[CI53110954757/job164464551488](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/53110954757/job/164464551488) Temurin21：core81（29 compressor+37 protocol/security+8 redaction+3 budget+4 concurrency）、stdio26（官方SDK E2E1+CLI4+subprocess21）、eval2=109/109，零失败/错误/跳过。真实构建JAR smoke 10/10固定证据召回，28次读取、28次目标行号标记出现，tool_errors=0、合成泄漏0、估算143298→11229、mean82.93ms/p95 206.31ms、process-group clean，LLM self-test 0 API；Stage2 8/8合成、40/40有限锚、112097→3629估算96.76%。不等于真实模型诊断或账单。

- **CS-011 P2 VERIFIED（原混合预算/保留链门槛；原P1硬上限继续VERIFIED）**：JvmLogCompressor:1142–1168,1249–1302记录实际预留链索引及额度，先输出预留链，过大的非预留链不再提前break；Test:610–667覆盖长普通链+短OOM业务帧两种顺序、40条GC混排、1024B硬上限及省略说明。原80GC和512B普通省略词用例也保持通过。有限合成回归闭合，非任意日志组合或真实超大生产日志充分验证。
- **CS-008 PARTIAL（分页验证改善但逐样本门槛仍待）**：stage1_head_to_head.py:211–219,352–391,494–503新增错误计数/读取计数、全局非零及逐调用目标行号标记断言；本次28/28是具体已执行读取的有限积极证据。不过:360读取 `raw_text`，而 FaultFixturesExportMain:40–53 的原始样本字段为 `raw_log`；:105,415–421未经重命名就传给run_shield_arm，到449–459输出行才进行重命名。因此当前缺失句柄检查未得到实际输入字节数，不能保证每个需分页的case执行读取；全局28/28不能证明遗漏case一定会被拒绝。:375还只是行号子串，不能证明同一已脱敏源行内容。建议对冻结语料独立确定每case是否需分页（按McpProtocolHandler:950–958的脱敏后UTF-8字节语义及已知契约），缺字段/应分页却无句柄/错行或错内容均须失败；逐case正负控并保留固定语料摘要。静态核对门槛缺口，未观察本次实际丢句柄。真实等预算盲测、完整usage及成熟外部Modern客户端仍待。
- **新增并发与隔离测试通过（限定范围）**：EvidenceStore:220–258,395–418在同步区完成授权后才更新LRU，句柄与当前条目及保留墓碑判重；ProtocolConcurrencyAndStressTest:137–193用16个同进程独立handler共享store、4轮128唯一handle、960次交叉拒绝与精确本方L2/L3；:197–231分页/乱序/不可压缩契约，:236–271两MiB Unicode单行超容、1024B缓存不破坏、合法LRU提升、拒绝后顺序保持及注入重复handle两条11B计量。已修具体边界，不证明16个真实第三方客户端、跨进程或任意租户资源配额，SECURITY.md明确共享cap可跨会话逐出。

当前[预发布 v0.1.0-preview](https://github.com/z1010223zero-pixel/mcp-context-shield/releases/tag/v0.1.0-preview)仍对应旧2361fbd，tag/资产元数据不变，不含上述修复；未下载/执行旧附件。CS014/015与其余旧#1–6/012/013有限验收继续有效。无新增确定运行时P1；仅维护审计文档，未运行项目代码、付费API、触发CI或改main/Issue/release。


## 审核记录 027 · 2027-01-01（UTC+8） — Per-case retrieval gates, config and stats edges

审核对象：main `8a71ab570d5c8fa026c20a245fbd44a351811546`（相对026向前6、落后0，9文件），GPT-6.2 Astra Ultra独立复核。[CI53118680828/job164488725766](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/53118680828/job/164488725766) Temurin21：core94（旧81+8配置/统计+5精度）+stdio26（官方SDK E2E1+CLI4+subprocess21）+eval2=122/122，零失败/错误/跳过；真实构建JAR Shield-only smoke 报10/10需分页、10/10通过、28/28目标行检查、10/10固定召回、0工具错误/合成泄漏，143298→11229估算，p95 316.17ms、进程组clean；LLM脚本self-test 0 API。Stage2 8/8合成，40/40有限锚，112097→3629估算96.76%；不是实际模型诊断准确率/账单。

- **CS-008 PARTIAL（原字段误用修正，逐case门槛加强）**：stage1_head_to_head.py:42–46,434–451已读取非空raw_log，不再默认为错误的raw_text；:459–478,600–609增加目标行内容及逐case读取结果、全局一致性，最新实际CI报10/10需读且通过。仍需独立验收预期：:85–90优先使用待测summary自报redacted_bytes决定requires_chunk，不是独立固定分母；:49–82允许通用脱敏占位符（整行占位符只要求源行非空），不能证明全部回读内容与独立脱敏原行严格一致。固定语料需独立冻结每case压缩/读取预期、脱敏源行与页；加入少报尺寸/缺句柄及合成错误掩码负控，并在CI实际运行新增本脚本 `--self-test`（本轮日志只证明head-to-head smoke和另一LLM脚本self-test）。无本轮实际漏读的证据，不将上述测试门槛缺口当运行时故障。真实同预算多轮三臂、完整usage及成熟外部Modern客户端仍待。
- **配置/统计有限边界通过**：ShieldConfig:45–52,134–234新增重复键/未知字段/类型/溢出拒绝、现有运行时最小值及stderr乘数界限；ConfigAndStatsEdgeTest:30–89合成正负控。StatsLogger:46,63–106,113–141严格字段写出、坏行跳过及同JVM静态append锁；Test:92–154验证合成坏行和150个并发事件不丢、输出仅生成时间、allowlisted action及数字。未证明跨进程写同文件完整性或历史日志被清理；SECURITY.md:26仍列session/protocol/tool字段，应同步新schema和历史记录边界。
- **精度有限修复通过**：JvmLogCompressor:650–656仅有监视器持有不再使空闲等待worker成为blocked证据；Stage2PrecisionAndFalsePositiveTest的5例覆盖健康启动、500.0ms阈值及子阶段、业务数字近似HTTP错误、正常WAITING/TIMED_WAITING持锁和截断正文区分。仅合成正负控，不等于实际生产误报率。

CS011、014、015及#1–6原限定VERIFIED不变，无新增确定生产P1/P2。[预发布 v0.1.0-preview](https://github.com/z1010223zero-pixel/mcp-context-shield/releases/tag/v0.1.0-preview)仍旧2361fbd，tag和资产元数据不变，不含此次修复。仅更新审计文档，未运行项目/API、触发CI或修改main/Issue/release。


## 审核记录 028 · 2027-01-01（UTC+8） — Independent fixed-corpus retrieval acceptance

审核对象：main `72de3a35bd1efebd9cc853a2b850a6dec446d182`（相对027向前2、落后0，4文件，仅评测脚本、CI与文档）。独立模型 GPT-6.2 Astra Ultra。[CI53124737064/job164507739161](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/53124737064/job/164507739161) Temurin21，94 core+26 stdio+2 eval=122/122，零失败/错误/跳过。新增接入CI的 head-to-head `--self-test` **HEAD_TO_HEAD_SELF_TEST_OK**，真实构建JAR Shield-only smoke 10/10需分页且10/10通过、28/28抽查、10/10固定召回、0工具错误/合成泄漏、估算143298→11229、p95 355.36ms、process-group clean；LLM自检0 API，Stage2 8/8、40/40有限合成锚，112097→3629估算96.76%。

- **CS-008 固定语料离线分页门槛 VERIFIED（整体仍 PARTIAL）**：stage1_head_to_head.py:106–122,479–511独立按冻结raw_log原始UTF-8大小计算逐case预期，不再信任被测summary的redacted_bytes；缺句柄、零/部分读取、错误结果边界有实际CI自测（125–165），全部10个固定样本需要且完成分页。:65–103 对原始行号和内容进行检查，整行掩码只允许PEM标记及源行处于相应私钥块，普通INFO伪掩码负控通过。该实现仅证实固定样本、当前阈值及抽查目标行的门槛；生产按脱敏后的字节数判定（McpProtocolHandler:950–958），临界输入存在合法不压缩的情形，原始字节门槛不是通用等价 oracle；掩码形态/源行归属亦非逐字节独立脱敏、完整页或PEM标记序号证明。更广泛应用应采用独立预期的脱敏后字节与行内容，区分不需分页的正控。原固定语料的缺句柄、少报、伪整行掩码及未执行自测问题通过限定验收。真实同预算盲测三臂、实际usage及成熟第三方Modern独立交互未完成，因此整体不得关闭。
- SECURITY.md:26–27 已同步实际过滤字段、同JVM append lock边界及历史日志不会自动改写。符合上一轮文档建议，未观察真实数据泄漏，无新的生产源码改动。

CS011/014/015及#1–6原限定验收保留，无新增确定生产P1/P2。现有[预发布 v0.1.0-preview](https://github.com/z1010223zero-pixel/mcp-context-shield/releases/tag/v0.1.0-preview)仍指向历史2361fbd，tag和资产元数据不变，不包含本轮改进。仅维护审计文档，未运行项目代码/API、改变main/Issue/release或触发CI。


## 审核记录 029 · 2027-01-01（UTC+8） — Protocol/redaction and stdio framing hardening

审核对象：main `e941eabd53c58434ad1c82b7b5b73d95672920fa`（相对028向前4、落后0，5文件）。独立模型 GPT-6.2 Astra Ultra。[CI53150514178/job164588414390](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/53150514178/job/164588414390) Temurin21，114 core+33 stdio+2 eval=149/149，零失败/错误/跳过，新增ProtocolAndRedactionAdversarialTest 20/20、StdioProxyFramingAndLifecycleTest 7/7。真实构建JAR Shield-only smoke 10/10需分页且通过、10/10固定召回、0工具错误/合成泄漏、估算143298→11214、p95 354.34ms、process-group clean；HEAD_TO_HEAD_SELF_TEST_OK、LLM自检0 API，Stage2 8/8、40/40有限合成锚，112097→3629估算96.76%。

- McpProtocolHandler:127–129,372–431 对重复JSON键、不可关联工具调用及非法参数收紧，read_chunk:1081–1098在窄化之前饱和大整型。新增AdversarialTest:35–77,83–112,123–140 固定非法call/重复键、大Unicode关联、混合结果块和整数分块正负控；:157–193有限脱敏与幂等测试通过。仅当前合成协议及脱敏样本，不是任意输入或第三方客户端全面兼容。
- StdioProxyRunner:299–305 超stderr阈值后继续丢弃剩余流而非立即关闭上游管道，FramingAndLifecycleTest:164–172验证超过2MiB合成stderr后仍获得正常JSON且诊断<1024；不保证总I/O有界，也不恢复后续正常stderr，README:92应同步实际行为。Runner:344–350仅保留有限形态INFO标签而非任意完整stdout脏行，不宣称零源文字回显。:527新增200ms reader join，Test:89–119仅证明当前可中断管道/有限HotSpot生命周期，不保证任意输入流或持续洪泛都退出。未观察真实秘密泄漏或新增确定安全回归。
- **CS-016 P2 OPEN — consistent integer normalization for evidence search.** McpProtocolHandler:1124–1127 对搜索的context_lines、max_matches仍直接窄化整型，:1167–1179公开schema为integer；EvidenceStore:319–322,351–363在此之后才限幅。合法超int范围的正整数可在窄化时回绕，返回数/上下文方向与已修复read_chunk不一致。明确输入范围、在窄化前统一饱和或显式拒绝，并用合成多匹配且按原行编号的证据验证上下界、超int及默认值。静态推导、未执行该负例；既有残余正确性边界，不证明泄漏或突破搜索工作预算，不据此重开#2。

CS008固定语料离线门槛仍VERIFIED、整体PARTIAL，真实同预算三臂、完整usage及成熟外部Modern客户端待验；CS011/014/015与#1–6原限定状态不变。旧[预发布 v0.1.0-preview](https://github.com/z1010223zero-pixel/mcp-context-shield/releases/tag/v0.1.0-preview)仍2361fbd，不含本轮改进。仅维护审计文档，未运行源码/API、触发CI、修改main/Issue/release。


## 审核记录 030 · 2027-01-02（UTC+8） — Evidence-search integer normalization

审核对象：main `23389fac0c2dfa5b3c3fef81eb7b20d4099b21b8`（相对029向前2、落后0，4文件）。独立模型 GPT-6.2 Astra Ultra。[CI53168815368/job164645955793](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/53168815368/job/164645955793) Temurin21，115 core+33 stdio+2 eval=150/150，零失败/错误/跳过；新增对抗测试1项（该类21/21），打包成功。构建JAR Shield-only smoke 10/10需分页且通过、28/28抽查目标行、10/10固定召回、0工具错误/合成泄漏、估算143298→11214、p95 355.89ms、process-group clean；HEAD_TO_HEAD_SELF_TEST_OK、LLM自检0 API，Stage2 8/8、40/40固定合成锚、112097→3629估算96.76%。

- **CS-016 P2 VERIFIED（原整数回绕验收）**：McpProtocolHandler:1081–1088,1095–1096,1124–1127 共用窄化前按符号饱和；EvidenceStore:321–322,351–363 限制上下文0..5、返回条数1..50及原始1基行号；Handler:1160–1161,1177–1178 明确公开schema边界。ProtocolAndRedactionAdversarialTest:127–180 用真实JSON调用本地handler并断言不转发，60个合成命中，默认返回15及首个L5–9、下界1及仅L7、上界50及L2–12，覆盖正负超int与回绕值。原问题限定通过，不是全部数值编码、每个snippet或外部客户端的全面验收；不改变#2既有结案。
- README:92 与stderr实际停止转发、继续丢弃直至EOF的行为一致，明确总I/O不受此限制、普通日志不会恢复。
- CS008固定语料离线门槛继续VERIFIED、整体PARTIAL；本次仅同步tracker，未补同预算盲测三臂、完整usage及成熟第三方Modern客户端。无本差异新增确定P1/P2，CS001–007/009–016及#1–6原限定状态保留。旧[预发布 v0.1.0-preview](https://github.com/z1010223zero-pixel/mcp-context-shield/releases/tag/v0.1.0-preview)仍2361fbd，不含本轮修复。

仅维护审计文档，未运行源码/API、触发CI、修改main/Issue/release。


## 审核记录 031 · 2027-01-02（UTC+8） — Compound UTF-8 evidence and extractor boundaries

审核对象：main `bee206e2252530f23ac24c598bf419ddd4ad4485`（相对030向前4、落后0，4文件）。独立模型 GPT-6.2 Astra Ultra。[CI53185348167/job164698203842](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/53185348167/job/164698203842) Temurin21，167/167（132+33+2），零失败/错误/跳过；新增EvidenceStoreAndCompoundUtf8Test 5/5、SearchAndExtractorAdversarialTest 12/12，打包成功。真实构建JAR Shield-only smoke 10/10需分页且通过、28/28目标行、10/10固定召回、0工具错误/合成泄漏、143298→11214估算、p95 304.08ms、process-group clean；HEAD_TO_HEAD_SELF_TEST_OK，LLM自检0 API；Stage2 8/8、40/40固定合成锚、112097→3629估算96.76%，不是实际语义诊断或账单。

- EvidenceStore:339–347将匹配期栈耗尽纳入受控预算失败；SearchAndExtractorAdversarialTest:59–84两组有界资源耗尽、无公开部分结果、随后正常查询、非法/越界查询及隔离控制。仅固定端点负控，未证明具体哪一预算守卫先触发或任意正则/资源上限。:88–124强化两个独立整数参数、精确返回数及合成脱敏检索；CS016原限定通过，#2不重开。
- EvidenceStoreAndCompoundUtf8Test:18–91采用合成复合故障、CRLF、非BMP字符、11档512–2048字节预算、至少一档精确边界与回读原行/前缀；物理同一行多规则命中仅计一次、两行重复计两次（Compressor:129–154）。:102–157覆盖访问顺序逐出、会话清理、配额恰好和超1字节拒绝；是核心组件组合及有限用例，非全协议/所有真实敏感信息验收。
- JvmLogCompressor:42–47,88–89,968–1038识别新增固定JUL记录边界、模块栈帧和suppressed续行；SearchAndExtractorAdversarialTest:144–217深因果链、suppressed-only、Kotlin/Scala栈帧、重复洪泛、JUL跨记录拒归因和重试级联通过；不覆盖所有加载器、语言和日志布局。
- **CS-017 P2 OPEN — separate stack discovery from rendering cap.** JvmLogCompressor:922–923,966–975,986–1003,1053–1066,1104–1105在前8个通用异常链内才更新部分全局标志并整体跳过其span；超出展示上限的嵌套异常会逐行再次计为独立链。:1267,1304–1309基于该计数报告遗漏。合成场景中前8个无因果的普通栈之后出现第9个含普通Caused by的栈，可能把唯一因果链报告为不存在、将1个遗漏链计成2个。原23389fa已有该残余，不是本轮新引入。应将有界span扫描/特征统计和前8个渲染解耦，合成第9个简单/嵌套/suppressed-only正负控，足够预算保留前8个，准确报告单个遗漏与全局标志，保留原行号与句柄。静态推导未执行此反例；不是证据安全泄漏/搜索预算问题。

CS008固定语料离线VERIFIED、整体PARTIAL，其他CS及#1–6原限定状态不变。旧preview仍2361fbd，资产摘要不变，不含新修复。仅更新审计文档，未执行项目/API、触发CI、修改main/Issue/release。


## 审核记录 032 · 2027-01-02（UTC+8） — CLI startup and burst lifecycle

审核对象：main `cd32d4062488643ab9517968fcb79539b362b0dd`（相对031向前2、落后0，3文件）。独立模型 GPT-6.2 Astra Ultra。[CI53189462574/job164711218216](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/53189462574/job/164711218216) Temurin21，176/176（132+42+2），零失败/错误/跳过；新增ShieldCliAndBurstResilienceTest 9/9，打包成功。构建JAR Shield-only smoke 10/10需分页且通过、28/28目标行、10/10固定召回、0工具错误/合成泄漏、143298→11214估算、p95 186.45ms、process-group clean；HEAD_TO_HEAD_SELF_TEST_OK、LLM自检0 API；Stage2 8/8、40/40固定合成锚、112097→3629估算96.76%。

- ShieldStdioMain:23–32,68–97,113–119 对缺值/未知参数、路径和IO错误使用有限诊断；StdioProxyRunner:245–264将配置相关组件构造置于启动子进程之前。ShieldCliAndBurstResilienceTest:38–148验证合成错误、不回显指定canary、帮助和版本、无效路径先于启动、损坏统计行及不可写统计仍可正常代理。测试classpath新JVM而非发布JAR的版本值验收；Windows文件锁分支未在Linux CI执行，未验证所有落盘权限或诊断渠道。
- ShieldCliAndBurstResilienceTest:194–250 验证24个不同ID逐一对应（20上游echo、2 read、2 search）、缓存证据和统计计数；:253–269 24通知不回包、不统计；输出已关闭的24在途调用按聚合事件计账。后者不是24个唯一响应可被真实可写客户端接收或业务恰好执行一次的证据；线程快照仅当前HotSpot/JVM固定命名范围。
- CS017原链统计问题仍OPEN（核心压缩器无改动）；CS008固定语料离线门槛VERIFIED、整体PARTIAL，同预算三臂盲测、完整usage与成熟第三方Modern客户端尚待验收。其余CS及#1–6限定状态不变。暂无本差异新增确定P1/P2；旧preview仍2361fbd，资产摘要未变，不含本次修复。

仅维护审计文档，未执行项目/API、触发CI、修改main/Issue/release。


## 审核记录 033 · 2027-01-02（UTC+8） — Exception span counting regression

审核对象：main `db20e15afe24cc65d5f43f8a2287cdbd4d7aa13d`（相对032向前2、落后0，3文件）。独立模型 GPT-6.2 Astra Ultra。[CI53198472355/job164739885781](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/53198472355/job/164739885781) Temurin21，177/177（133+42+2），零失败/错误/跳过；SearchAndExtractorAdversarialTest 13/13（新增1），打包成功。构建JAR Shield-only smoke 10/10需分页且通过、28/28目标行、10/10固定召回、0工具错误/合成泄漏、143298→11214估算、p95 367.0ms、process-group clean；HEAD_TO_HEAD_SELF_TEST_OK、LLM自检0 API；Stage2 8/8、40/40固定锚、112097→3629估算96.76%。这里引用公开CI而非作者另次本地p95。

- **CS-017 P2 VERIFIED（原第9异常链统计范围）**：JvmLogCompressor:971–1008,1011–1017,1044–1067 将有界span扫描、因果/业务帧标志、JVM_SIGNAL统计与8条渲染上限解耦，结束统一i=j，超展示上限的嵌套链不再被分成多个遗漏。SearchAndExtractorAdversarialTest:220–281以同一8192字节预算、8条前导链和第9条简单/含双Caused by及业务帧/仅Suppressed三个合成控制验证：均恰好遗漏1、显示第8不显示第9、L1与L22及合成handle保留，因果/业务标志分别false/true/false，并检验nested摘要标志为true。原有限验收通过；不是对所有异常方言、任意混合日志、单独hasJvmSignal正控或实际句柄取回的全面验收。未独立执行源码。
- CS-016 tracker同步为限定VERIFIED，与030一致。CS008固定语料离线门槛VERIFIED、整体PARTIAL，同预算真实三臂盲测、完整usage与成熟第三方Modern客户端待验；#1–6原结案无需操作。本diff暂无新增确定P1/P2。旧preview tag仍2361fbd、资产摘要未变，不含此修复。

仅维护审计文档，未执行项目/API、触发CI、修改main/Issue/release。


## 审核记录 034 · 2027-01-02（UTC+8） — Late causal evidence and bounded local metadata

审核对象：main `816bae842414373e4d10fba8fbf68ba81ee524ac`（相对033向前4、落后0，5文件）。独立模型 GPT-6.2 Astra Ultra。[CI53221227284/job164812090053](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/53221227284/job/164812090053) Temurin21，206/206（162+42+2）零失败/错误/跳过；新增MultiChainAndPolicyBoundaryTest 18/18、YamlBombAndStatsRecoveryHardeningTest 11/11。构建JAR Shield-only smoke 10/10需分页并通过、28/28目标行、10/10召回、0工具错误/合成泄漏，143298→11213估算、p95 349.16ms、process-group clean；HEAD_TO_HEAD_SELF_TEST_OK、LLM自检0 API、Stage2 8/8、40/40锚、112097→3629估算。固定合成证据，不是实际模型诊断或账单。

- JvmLogCompressor:720–766,769–785 处理首个downstream信号即nested concrete cause的情况；MultiChainAndPolicyBoundaryTest:28–111 以11条前导链和第12条验证8条展示、4条遗漏、late OOM/downstream/startup/deadlock及原始行号，另有无业务栈帧的首因果timeout正控。suppressed/elided例仅检查全局标志，无实际句柄回读或所有晚到信号展示保证；CS017既定范围保持限定VERIFIED。:151–197 字面工具名、UTF8阈值511/512原样、513压缩、摘要预算及不支持类型的受控处理/不缓存。
- ShieldConfig:38–40,136–156,176–179 在YAML解析前按1 MiB字节上限限制读取；YamlBombAndStatsRecoveryHardeningTest:26–81 固定别名、类型/数值、默认值/BOM、目录和超限注释等正负控。依赖库本身的解析限制，不是新自定义安全解析器或所有YAML资源边界证明；缺恰好上限与多字节边界的独立对照。
- StatsLogger:72–115 按64 KiB行保留上限并受控排空，:152–174 对未结束旧记录分隔后追加，JVM本地锁与best effort I/O；同Test:88–150验证合成旧碎片后新事件、超大整行、合法末行、4 writer×20和并发reader、long计数与路径错误。不等价跨进程锁、原子快照、实际断电/进程崩溃或落盘持久性；建议补精确边界三组及需支持多进程时明确契约。
- CS008固定语料门槛仍VERIFIED、整体PARTIAL，真实同预算三臂、完整usage和成熟第三方Modern客户端未完成。CS001–007/009–017既有范围和#1–6结案保持，暂无新增确定P1/P2。旧preview tag与资产摘要未变，不含本次修复。

仅维护审计文档，未执行项目/API、触发CI、修改main/Issue/release。


## 审核记录 035 · 2027-01-02（UTC+8） — Redaction matrix and concurrent cache generations

审核对象：main `a6e3135cc212c794640b7d1af7567da116a039c8`（相对034向前2、落后0，2文件）。独立模型 GPT-6.2 Astra Ultra。[CI53224330072/job164822199962](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/53224330072/job/164822199962) Temurin21，495/495（451+42+2）零失败/错误/跳过；新增RedactionFuzzAndConcurrencyStressTest 289/289。构建JAR Shield-only smoke 10/10需分页并通过、28/28目标行、10/10召回、0工具错误/合成泄漏，143298→11213估算、p95 248.85ms、process-group clean；HEAD_TO_HEAD_SELF_TEST_OK、LLM自检0 API、Stage2 8/8、40/40锚、112097→3629估算。固定语料，并非模型诊断/账单。

- RedactionEngine:189–223 两条规则扩展固定YAML单引号边界的结构保持。RedactionFuzzAndConcurrencyStressTest:28–73 固定seed的16×18个合成格式/键值/换行组合，检查测试标记不出现、保留诊断上下文及物理行数、同输入重复执行的一致性。是RedactionEngine组件正控，不是任意YAML、安全规则覆盖所有秘密、二次脱敏幂等性或全部协议端到端证明。
- 同Test:83–136 8会话、16线程、128轮、单上游、2048字节有效负载配额。实际EvidenceStore同会话同代读取/原行检索、跨会话拒绝、上一代淘汰及失败无数据返回、每次容量检查和最后配额相等；分阶段barrier不证明所有写/读/销毁交错、跨进程、JVM总内存上界或协议层任意多上游并发，非真实外部MCP客户端执行。
- CS001–007/009–017既有范围限定VERIFIED、#1–6结案保持；暂无本差异新增确定P1/P2。CS008固定语料门槛VERIFIED、整体PARTIAL，真实同预算三臂盲测、完整usage及成熟第三方Modern客户端尚待验收。旧preview tag及资产摘要不变。

仅维护审计文档，未执行项目/API、触发CI、修改main/Issue/release。


## 审核记录 036 · 2027-01-02（UTC+8） — Stdio edge controls and retired handle isolation

审核对象：main `a47236cf8fc20467f0d80dc33643008501382725`（相对035向前6、落后0，8文件）。独立模型 GPT-6.2 Astra Ultra。[CI53231939833/job164846814669](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/53231939833/job/164846814669) Temurin21，504/504（453+49+2），零失败/错误/跳过；新增EvidenceStoreTombstoneIsolationTest 2/2、StdioFramingAndCancellationEdgeTest 5/5、StatsLoggerAndCliRedactionEdgeTest 2/2。构建JAR Shield-only smoke 10/10需分页且通过、28/28目标行、10/10召回、0工具错误/合成泄漏，143298→11213估算、p95 310.42ms、process-group clean；HEAD_TO_HEAD_SELF_TEST_OK、LLM自检0 API、Stage2 8/8、40/40固定锚、112097→3629估算。不是实际模型诊断/账单。

- EvidenceStore:230–234,402–439,442–462 分隔已退休句柄归属及处理自定义生成器空值。EvidenceStoreTombstoneIsolationTest:34–61 验证有限过期/淘汰的同会话与不同会话/上游状态，:65–88 验证空/空白/近期重复生成值的回退。**CS-018 P2 OPEN（退休句柄一致性补验）**：需统一存活记录与所有仍保留的退休记录的唯一性生命周期。建议增加混合高周转、确定性生成器重复值的合成回归，验证原所有者read/search不得误关联新证据，同时保留正确状态和有界容量。已有有限测试通过；静态一致性风险，未观测实际访问错误或安全事件，未执行新反例，不宣称默认随机生成器已发生冲突。
- McpProtocolHandler:380–396 单对象及method类型验证；StdioFramingAndCancellationEdgeTest:159–217 真实测试子进程验证不转发被拒工具、不同ID类型、通知及被允许的未知工具，取消测试是有限通知透传而非命中在途调用后的真实取消。:220–251 超1MiB ASCII合法帧、小容量限制及EOF中断控制，非证明在未收EOF时所有超限帧即时拒绝；上游不完整响应受控终结。:255–294 控制字符、虚拟工具参数与策略优先级，非任意协议消息或所有取消竞态。
- StatsLogger:92–103,148–156 非负与饱和处理；ShieldStdioMain:121–128缺失统计文件诊断脱敏；StatsLoggerAndCliRedactionEdgeTest:16–48 有限合成坏行、数值、路径标记控制，不是任意路径内容无泄漏或接近Long.MAX_VALUE饱和边界的独立执行。
- CS001–007/009–017原范围限定VERIFIED，#1–6维持结案，CS008固定语料门槛VERIFIED、整体PARTIAL（真实同预算三臂盲测、完整usage及成熟第三方Modern客户端待验）。旧preview资产摘要不变，不含本轮修复；未发现新的确定P1。

仅维护审计文档，未执行项目/API、触发CI、修改main/Issue/release。


## 审核记录 037 · 2027-01-02（UTC+8） — Retired-handle lifecycle regression

审核对象：main `294e58c4375a4d00397a148136d065eb2a505bdc`（相对036向前2、落后0，3文件）。独立模型 GPT-6.2 Astra Ultra。[CI53241202081/job164876662455](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/53241202081/job/164876662455) Temurin21，505/505（454+49+2），零失败/错误/跳过；EvidenceStoreTombstoneIsolationTest 3/3。构建JAR Shield-only smoke 10/10需分页且通过、28/28目标行、10/10召回、0工具错误/合成泄漏，143298→11213估算、p95 225.32ms、process-group clean；HEAD_TO_HEAD_SELF_TEST_OK、LLM自检0 API、Stage2 8/8、40/40锚、112097→3629估算。固定语料，不是模型诊断或账单。

- **CS-018 P2 VERIFIED（仍在保留范围内的退休句柄）**：EvidenceStore:181–193,234–242,412–430,441–457 将退休状态和所有者保留统一到有界映射，分配直接检查现存记录与两类退休记录，状态查找同时验证所有者；去掉独立注册表。EvidenceStoreTombstoneIsolationTest:90–167 两组对称高周转（2200轮合成写入、2200轮推进时钟后写入），确定性生成器重复提供原锚ID，断言分配回退、原所有者read/search仍返回原退休状态且内容/匹配为空、不同会话或上游返回not found、有效负载容量受限。第一组是2200轮写入，不能等同精确2200次逐出。补齐036限定验收；不证明退休记录永久保留、任意供应器/跨进程、总heap上界或真实外部MCP客户端。没有实际泄漏观测，本次未独立执行源码。
- CS017 tracker同步为限定VERIFIED，CS001–007/009–018既定范围及#1–6结案保持；本diff无新增确定P1/P2。CS008固定语料门槛VERIFIED、整体PARTIAL，真实同预算三臂盲测、完整usage及成熟第三方Modern客户端未完成。旧preview tag与资产摘要不变，不含本轮修复。

仅维护审计文档，未执行项目/API、触发CI、修改main/Issue/release。


## 审核记录 038 · 2027-01-02（UTC+8） — Mixed line terminators and OOM anchors

审核对象：main `00bf4d9f4d6f981fc549a6a125e71d9248cabe7b`（相对037向前2、落后0，4文件）。独立模型 GPT-6.2 Astra Ultra。[CI53251461657/job164909473061](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/53251461657/job/164909473061) Temurin21，511/511（460+49+2），零失败/错误/跳过；新增ShieldConfigAndCompressorAdversarialTest 6/6。构建JAR Shield-only smoke 10/10需分页且通过、28/28目标行、10/10召回、0工具错误/合成泄漏，143298→11213估算、p95 359.69ms、process-group clean；HEAD_TO_HEAD_SELF_TEST_OK、LLM自检0 API、Stage2 8/8、40/40锚、112097→3629估算。固定语料，不是模型诊断或账单。

- ShieldConfig:45–50 阈值最小0，AdversarialTest:21–35 有限int边界和不支持profile；JvmLogCompressor:360–390,472–485 为长前缀后的OOM锚增加保留路径，:915支持混合换行。Test:47–99 覆盖混合终止符、深层suppressed和重复栈帧下另一根因、1MiB单行末端OOM在512/8192预算下保留、非BMP字符截取。仅压缩器/配置组件；非实际句柄取回或全部非OOM长行锚保证。
- **CS-019 P2 OPEN — shared line-number contract.** 新压缩器:915与EvidenceStore:228,242 的分行契约不一致。McpProtocolHandler:970–998 将同一已脱敏文本依次缓存和压缩，RedactionEngine:703–715,717–756 对不触发规则的文本不转换换行。直接沿用本轮mixedTerminatorsKeepSourceNumbersAndOriginalByteCount合成样例，摘要5行且OOM锚L4，而缓存只有3行且OOM在L3；readChunk:273–288 会将越界起点限制为最后一行，因此无法按摘要L4取回同一编号。新增测试只调用压缩器并给合成句柄，未覆盖实际store/search/read联动。建议统一物理行切分语义并保持原UTF-8字节计量口径，新增tools/call→search→read_chunk的CR-only、CRLF、LF及混合/末尾空行真实协议回归，断言行数、同锚编号和字节数。源码及确定性分行核算，未执行该协议反例；未观察生产事故，也不否定旧CS004在原有限输入上的验收。
- CS001–007/009–018原范围限定VERIFIED，#1–6维持结案；CS008固定语料门槛VERIFIED、整体PARTIAL（真实同预算三臂盲测、完整usage及成熟第三方Modern客户端待验）。旧preview tag、资产摘要不变，不含后续修复；未发现新的确定P1。

仅维护审计文档，未执行项目/API、触发CI、修改main/Issue/release。


## 审核记录 039 · 2027-01-02（UTC+8） — Stdio termination and redaction boundaries

审核对象：main `0b92860edcdc675dda2e2292c3291dbafd396644`（相对038向前4、落后0，7文件）。独立模型 GPT-6.2 Astra Ultra。[CI53259488818/job164934982078](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/53259488818/job/164934982078) Temurin21，534/534（475+57+2），零失败/错误/跳过；新增RedactionAndProtocolBoundaryMatrixTest 15/15、StdioProxyShutdownAndCliMatrixTest 8/8。构建JAR Shield-only smoke 10/10需分页且通过、28/28目标行、10/10召回、0工具错误/合成泄漏，143298→11213估算、p95 233.69ms、process-group clean；HEAD_TO_HEAD_SELF_TEST_OK、LLM自检0 API、Stage2 8/8、40/40锚、112097→3629估算。固定语料，不是模型诊断或账单。

- RedactionEngine:82–88,125–130 增补URL与短JWT合成凭据覆盖；RedactionAndProtocolBoundaryMatrixTest:21–68验证有限嵌套JSON、多行、URI与凭据样例及二次脱敏稳定性，:70–127验证混合内容结构、通知、非法ID与catalog generation控制。McpProtocolHandler:547–555显式null不再被当作通知；本轮通过不证明通用凭据零泄漏或完整外部客户端兼容。
- StdioProxyRunner:337–346,392–403,486–572 对不支持的帧包装停止处理，直接子进程通过ProcessHandle有界结束；ShieldStdioMain:83–122对空白命令/缺值和缺失统计路径诊断改善。StdioProxyShutdownAndCliMatrixTest:155–197使用真实JVM子进程，测试输入/输出分片、早EOF、非零退出、stderr超长行、等待中断以及不支持帧控制；:199–227另验证CLI选项/省略路径。限定测试中的直接子进程，不泛化进程树、任意输出背压或所有中断时序。
- **CS020 P2 OPEN — Shutdown cleanup interruption.** StdioProxyRunner:488–496,509–515,525–545,554–572 若在关停期间等待直接子进程或等待泵线程时发生中断，存在传播中断之前未走完待处理请求的终态和会话清理的控制流。MatrixTest:125–146,189–190仅对活跃会话中断并断言异常和直接子进程退出，未校验关停阶段未答ID的终态。建议以显式同步的合成测试，在输入结束而输出仍可写时验证关停中断、已接受ID恰一次终态、直接子进程退出、剩余有界清理及异常传播。静态控制流核对，未独立运行新增场景；会话缓存为run内局部，不声称永久泄漏，也不否定原CS005/009有限路径。
- CS019仍OPEN：压缩/缓存分行生产代码未变，新CRLF测试针对PEM及stdio传输，并非实际检索锚。CS001–007/009–018原范围限定VERIFIED、#1–6维持结案；CS008固定语料门槛VERIFIED、整体PARTIAL（真实同预算三臂盲测、完整usage及成熟第三方Modern客户端待验）。旧preview tag/资产摘要不变，不含后续修复；未发现新增确定P1。

仅维护审计文档，未执行项目/API、触发CI、修改main/Issue/release。


## 审核记录 040 · 2027-01-02（UTC+8） — Physical line contract and shutdown interruption

审核对象：main `714dc0c46191ebe1a27660b13024baadd24f1ad8`（相对039向前4、落后0，7文件）。独立模型 GPT-6.2 Astra Ultra。[CI53264952771/job164952182094](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/53264952771/job/164952182094) Temurin21，540/540（480+58+2），零失败/错误/跳过；SharedLineNumberContractTest 5/5，StdioProxyShutdownAndCliMatrixTest 9/9。构建JAR Shield-only smoke 10/10需分页且通过、28/28目标行、10/10召回、0工具错误/合成泄漏，143298→11213估算、p95 229.03ms、process-group clean；HEAD_TO_HEAD_SELF_TEST_OK、LLM自检0 API、Stage2 8/8、40/40锚、112097→3629估算。固定语料，不是模型诊断或账单。

- **CS019 P2 VERIFIED（原行号契约）**：EvidenceStore:190–213,258–274和JvmLogCompressor:915共享物理分行；字节计量在已脱敏字符串分行前。SharedLineNumberContractTest:104–156,159–242以真实handler、tools/list→tools/call→实际返回handle→search/read，mixed含末尾空行5/L4、CR-only/CRLF/LF各4/L3、CR-only多行脱敏6/L5。四个未修改正文的ASCII样例检查UTF-8字节，脱敏例核查摘要和OOM锚，非所有缓存正文脱敏的独立证明。非外部MCP客户端/新样例shaded进程；EvidenceStore:314–319页内容固定LF拼接，CRLF保留行尾CR，孤CR呈现为LF，不承诺任意混合原始字节逐字还原。
- **CS020 P2 VERIFIED（原限定清理路径）**：StdioProxyRunner:488–552,563–624记录中断并完成有界等待、待答终态、会话清理，最后恢复中断状态并传播异常。StdioProxyShutdownAndCliMatrixTest:201–310真实直接JVM子进程ready、输入EOF、runner TIMED_WAITING且输出可写后中断，断言InterruptedException、ID1恰一条-32099且finally检查直接子进程已退出；:132–140同时增强活跃会话中断终态。TIMED_WAITING证明限时等待状态，不证明必定停留在stopUpstream这一方法；未逐个join/二次中断/任意输出背压、独立探针确认缓存清理、进程树或真实客户端断线。生产控制流与有限真实子进程证据足以通过原窄范围，不泛化关停保证。
- CS018 tracker已同步，CS019/020待同步；CS001–007/009–020既定范围限定VERIFIED、#1–6维持结案；CS008固定语料门槛VERIFIED、整体PARTIAL（真实同预算三臂盲测、完整usage、成熟第三方Modern客户端待验）。旧preview tag/资产摘要不变，未发现本轮新增确定P1/P2。

仅维护审计文档，未执行项目/API、触发CI、修改main/Issue/release。


## 审核记录 041 · 2027-01-02（UTC+8） — Acceptance and tracker synchronization

审核对象：main `7549f05c9bfbe61c7dc18af8826c21a0575a0054`（相对040向前1、落后0，3文件，仅docs）。独立模型 GPT-6.2 Astra Ultra。[CI53272873557/job164977423057](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/53272873557/job/164977423057) Temurin21，540/540（480+58+2），零失败/错误/跳过；SharedLineNumberContractTest 5/5、StdioProxyShutdownAndCliMatrixTest 9/9。构建JAR Shield-only smoke 10/10需分页且通过、28/28目标行、10/10召回、0工具错误/合成泄漏，143298→11213估算、p95 287.77ms、process-group clean；HEAD_TO_HEAD_SELF_TEST_OK、LLM自检0 API、Stage2 8/8、40/40锚、112097→3629估算。固定语料，不是模型诊断或账单。

- ACCEPTANCE/REVIEW_TRACKER/ROADMAP同步Audit040，CS019/020只在原门槛VERIFIED，明确孤CR在分页中呈现为LF、非混合行尾逐字节复原，关停TIMED_WAITING不定位具体等待方法，非进程树/二次中断等全面保证。历史229.03ms引用040精确CI，不与本轮287.77ms混淆。生产和测试源码无改动。
- CS001–007/009–020限定VERIFIED、#1–6维持结案；CS008固定语料门槛VERIFIED、总体PARTIAL（真实等预算多轮盲测、完整usage与成熟第三方Modern客户端仍待验）。无新增确定P1/P2，旧preview及资产摘要不变。

仅维护审计文档，未执行项目/API、触发CI、修改main/Issue/release。


## 审核记录 042 · 2027-01-02（UTC+8） — Statistics recovery and redacted evidence consistency

审核对象：main `647930598d0b8b5a528cc2d797b05fa09909276d`（相对041向前2、落后0，4文件）。独立模型 GPT-6.2 Astra Ultra。[CI53282551631/job165008368511](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/53282551631/job/165008368511) Temurin21，544/544（484+58+2），零失败/错误/跳过；新增StatsLoggerAndExtractorFuzzTest 4/4。固定smoke 10/10需分页、28/28、10/10证据召回、0 errors/leaks，143298→11213估算token，p95 259.02ms，clean shutdown；Stage2 8/8、40/40、112097→3629估算token；head-to-head/LLM self-test 通过，0 API调用。非实际模型账单或独立真实客户端诊断。

- StatsLogger:106–121、134–139 损坏UTF-8整行跳过，正长度估算等价ceil(n/4)且避免int加法溢出；新测试:22–34损坏行和追加恢复、:38–61同JVM 6×32并发写入及非负/总量断言。非跨进程写入、实际超大字符串或模型计费复验。
- 新摘要显示清理和有限合成测试改善可读性。**CS-021 P1 OPEN**：各输出面脱敏一致性尚未达到闭环验收，需要统一安全表示且保持物理行锚点、对完整协议链（摘要、只读证据索引/缓存、读/搜、小结果）使用无真实秘密的合成数据增加一致性回归，并核对统计含义。本轮测试并不证明所有出口一致；未观察实际泄露。敏感细节不在公共审计记录中展开。
- CS001–007/009–020在既定范围内VERIFIED，#1–6 CLOSED；CS008固定语料门槛通过、整体PARTIAL（真实三臂/native retrieval/usage及Modern独立验收尚待）。旧preview tag和资产未改变。

仅维护审计文档，未执行项目、触发CI、调用API、改main/Issue/release。


## 审核记录 043 · 2027-01-02（UTC+8） — Unified egress and protocol state boundaries

审核对象：main `77d5c69eecb5f1d15848763d3c9f21f869df290d`（相对042向前7、落后0，11文件）。独立模型 GPT-6.2 Astra Ultra。[CI53290363199/job165033163524](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/runs/53290363199/job/165033163524) Temurin21，557/557（497+58+2），零失败/错误/跳过；新增RedactionConsistencyContractTest 4/4、ProtocolHandlerStateMachineFuzzTest 6/6、CompressorAndRedactionDeterminismFuzzTest 3/3。打包JAR smoke 10/10需分页及召回、28/28、0 errors/leaks、143298→11213估算token、p95 271.62ms、process_group_clean；Stage2 112097→3629估算（96.76%），40/40锚点、8/8样本，self-tests 0 API。

- **CS021 P1 OPEN（部分复验通过）**：RedactionEngine:700–774统一表示，Handler:1000–1028同一安全文本用于阈值以下结果、缓存和摘要。RedactionConsistencyContractTest:85–176 实际handler发现/调用→handle→read/search L19/L20与合成内容、统计；:178–230 双模式小结果、严格模式异类结果与错误/元数据；:232–273正常显示格式清理不虚增脱敏数；:275–288有限普通流式诊断。核心已补强，但完整生产诊断路径仍需在有界条件下验证安全状态一致性；现用例不能关闭全部出口门槛。追加合成、无真实秘密的生产stdio边界回归，并验证后续诊断、终止和资源上限。未观察实际泄露，不公开敏感构造。
- **CS022 P2 OPEN**：关联标识符应与已受理请求的 JSON-RPC ID 精确一致；统一文本输出处理不应静默改变协议关联字段。若某类ID不支持，应在受理前明确拒绝并保持协议一致。增加合法非敏感字符串ID的双请求、乱序成功与错误回复对照，并核对pending回收。源码确认契约缺口，未实际运行或观察真实串包。新状态机测试主要使用整数，无法证明此边界。
- ProtocolHandlerStateMachineFuzzTest 6/6覆盖三个handler的600次固定种子交错、深度限制、重复/反向关联及有限标准错误改写，不是600并发真实客户端或通用错误脱敏保证；CompressorAndRedactionDeterminismFuzzTest 3/3有限固定语料、并发及格式负例。CS008固定语料继续通过、真实模型三臂/usage/独立Modern整体PARTIAL。CS001–007/009–020限定VERIFIED、#1–6 CLOSED，旧preview不变。

仅维护审计文档，未运行项目或API、触发CI、改main/Issue/release。
