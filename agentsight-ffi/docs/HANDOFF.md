# AgentSight 工具 span 增强第三轮补测交接

## 可直接发给 Claude 主 Agent

> 现在执行 AgentSight 第三轮补测。先读 agentsight-ffi/docs/HANDOFF.md 和同目录任务书，按第 2、3.5、3.6、7.4、8 节执行到收尾。你做唯一调度者，沿用原多 Agent 模式。每次只派一名测试子 Agent，结束并清场后再派一名新上下文的只读验收子 Agent。两地全程串行，无需逐批请示。保留前两轮，按第二轮 CSV、报告差集和新判据逐项复核，补测全部剩余项。确认实际加载 D-002 修复后必测 FT-10-001、002、003、007。原机只做现有业务复测和日志取证，宿主、夹具和受控动作限独占测试节点。只执行任务书授权清单，超出则记原因并继续，遇安全停机条件先恢复。每条落盘，断点续测，直至 180 行均有可追溯结论。禁止改产品、操作 ICAgent 服务、查平台或在正文模拟工具调用。最后给出累计结果、本轮实测与历史沿用、缺陷、恢复状态和产物绝对路径。

## 先核对交付物和调度权

- 从本次交付的 agentsight-ffi/ 执行命令，保留相对路径 ../bpf/agentsight_tool_marker.c、include/agentsight.h、tests/capture.c、tests/supplement/ 以及 docs/ 的任务书、空白 CSV 和本文件。使用匹配的 ABI 5 采集库、ABI 2 marker、修复探针及现有依赖。核实运行进程实际导入的 _execution.py，按任务书第 3.1 节比对指纹。相同包版本不代表修复生效。缺少独立节点或修复版本时，继续可验证项，不在原机搭第二个宿主。
- 先读[任务书](AgentSight-Span增强功能测试任务书.md)和第二轮 run-20261221t1300 的 test_results.csv、test_report.md、gap_analysis.md、D002_analysis.md、defects.md、restore.md、HANDOFF.md、progress.jsonl。仅按证据索引回溯第一轮 run-20261218t2030。前两轮只读。所有原测试均在 ICAgent 升级后开始，无需重建升级前时间线。
- 在原测试账号下定位第二轮实际状态根目录和目标级独占锁。确认两地无并行调度、无在途请求或未恢复操作。持有原锁期间检查 current.json 和第三轮专用 current-round3.json。旧轮已收尾不阻止新一轮。第三轮已有目录或初始化中断时先核实指针、候选目录及输入指纹，接续已有进度，禁止新开重复轮次。无法安全确认所有权则只读退出。

## 首次启动第三轮

仅确认没有第三轮记录后在锁内执行。以下 STATE 使用原测试账号默认位置。若历史按实例分目录，取实际包含第二轮 runs/ 的目录。不要在独立节点再建第二份主表。

    umask 077
    STATE="$HOME/.local/state/agentsight-span-test"
    PREV="$STATE/runs/run-20261221t1300"
    NEXT="$STATE/runs/run-$(date -u +%Y%m%dt%H%M%Sz)-r3"
    python3 -B tests/supplement/round3.py --previous "$PREV/test_results.csv" --new "$NEXT"

1. 命令校验 180 个唯一编号和五列表头，核对新版第 6 节，创建全新私有目录，复制只读任务书、空白表和本交接模板并生成 reconcile.json。错误时先核实源表、路径和已有目录，不覆盖旧文件。命令不启动测试、不获取锁、不判定通过。
2. 主 Agent 原子写入 current-round3.json，记录 run_id、两地目标代号、运行目录、主 Agent 标识、输入位置及 SHA-256、状态。建立 progress.jsonl、restore.md 和证据索引。每次重启调度先按第 3.5 节恢复 NEXT 和上次序号。当前运行的 CSV 和交接只在 NEXT 更新。保留 current.json 不动。
3. 对比摘要的 129 通过、4 失败、39 未验证、8 跳过。非通过合计 51 条，摘要列出的编号去重后为 52 条。实际旧表和证据优先。逐项解释 non_pass、report_only、csv_only 和 changed_criteria，先处理 review_or_retest 的并集，再审 prior_pass_review。D-002 四项始终重测，旧通过受影响时也要重测。证据不足不继承。
4. S0 后按第 3.6 节推进。D-002 四项各至少三次真实业务调用。按第 7.4 节逐组运行独立夹具，d002 组件组不能代替真实业务请求。逐组检查原始事件、工具记录、统计和每次清理。共用取证只做一次，验收每批不超过 5 个编号。每个子 Agent 只返回短摘要和证据索引，正文不粘贴原始协议或日志。
5. 主 Agent 在验收后逐条写进度、原子替换五列 CSV 并刷新交接。检查点使用第一条命令，收尾再用第二条。命令只核对结构与状态，仍要独立复核证据、差异、版本及恢复。

    python3 -B tests/supplement/round3.py --audit "$NEXT/test_results.csv"
    python3 -B tests/supplement/round3.py --audit "$NEXT/test_results.csv" --final

## 运行交接表

仅在运行副本更新本表，保留启动指令。每批及每次受控动作前后刷盘。阶段切换或上下文将满时，若目标客户端有 handoff 技能，用原生 Skill 调用生成交接摘要，核对脱敏后写回本表。技能不可用则按本表手工生成。客户端中断后重新发送第一段指令即可按断点接管。

| 项目 | 状态或填写要求 |
|---|---|
| 轮次、更新时间、调度者和锁 | 第三轮交付模板，未启动 |
| 两地环境 | 目标代号、节点用途、Worker 身份与启动标识、版本、运行时探针与库指纹、READY、日志游标 |
| 入口 | 交付根、前轮与本轮绝对路径、指针、证据索引、输入校验值 |
| 对账 | 实际旧表五态、差集编号及处置、旧证复核、D-002 四项和受影响回归进度 |
| 主表 | 初始 180 条待执行，运行后填累计五态、是与否、本轮新实测和沿用数 |
| 阶段与序号 | S0，progress.jsonl 最后完整序号 0。逐批记录编号、变体、尝试号、执行及独立复核状态 |
| 安全与恢复 | 待恢复事项、当前状态、restore.md 条目、阻塞原因、可安全执行的恢复动作 |
| 下一动作 | 先核对调度权与断点。续测从首个未完成变体或待复核证据开始 |
| 最终产物 | 按第 8 节核对 180 条、两地恢复和报告，登记绝对路径及最后序号，标记已收尾后释放锁 |
