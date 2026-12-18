# libagentsight：进程内工具 span 证据采集

## ICAgent 交付文档入口

拿到 `.so + 头文件` 的接入同事无需执行 make/cargo，只需准备匹配的运行依赖和 Go/cgo 工具链。
建议先读功能范围，再按接口和Go示例接入，最后用需求清单对齐联合验收：

1. [动态库接口说明](docs/01-动态库接口说明.md)：11个函数的输入输出、错误、结构全字段与所有权。
2. [Go接入与构建示例](docs/02-Go接入与构建示例.md)：从二进制交付包编译消费程序，不重新编译采集库。
3. [当前版本功能与边界](docs/03-当前版本功能与边界.md)：实际支持范围、事件语义、部署条件及未验证项。
4. [ICAgent适配需求](docs/04-ICAgent适配需求.md)：能力与验收要求，不指定ICAgent内部实现。

下文保留模块维护说明；源码构建与二进制使用是不同流程。本地复测不会自动更新既有交付包。

本模块供 ICAgent 等 Go/C 宿主加载。Rust 提供稳定 C ABI、后台线程、有界队列、
eventfd、错误和统计；直接调用现有 C/libbpf 采集核心。**不启动 AgentSight 或
`bpf/process` 子进程，不包含 Tokio、数据库、LLM 解析和 OTLP 上报。**

业务进程仍加载独立的 `libagentsight_tool_marker.so`，由 AgentArts SDK 复用正式 Jiuwen 工具 span，
同步调用 bind、switch 和 unbind。采集库不能代替 marker，不能自行生成或猜测工具上下文。

## 增强功能的维护范围

工具 span 增强仅通过本动态库向宿主交付关联证据；证据子 span 的创建及上报由
ICAgent 等宿主完成。本分支不再保留独立 collector 的增强参数、增强证据投影、
增强 OTLP exporter，以及 `bpf/process` 的 Python 工具关联命令行参数。
上游原有的独立采集、分析和 OTLP 功能保留，但不作为本动态库增强链路的一部分。

`bpf/process.c`、关联字段 JSON 序列化和进程内输出适配器仍由动态库使用，
不能作为独立模式代码一并删除。本版公共库 ABI v5、事件 schema v3，业务 marker 保持 ABI v2。
read/write保留聚合：时间条使用首次入口至末次返回的覆盖时长；属性分别输出
`agentsight.elapsed_time_with_gaps_ns`（含调用间隔）与`agentsight.syscall_time_sum_ns`
（逐次调用耗时之和，不含调用间隔）。ICAgent需同步适配schema 3，不是仅替换库。
当前验证范围以随包实施、独立复验与评审报告为准；历史结果不代表 ABI v5 本轮实测，真实 ICAgent 联调尚未完成。

## 交付与构建

- `lib/libagentsight.so`：ICAgent 进程加载的采集库。
- `include/agentsight.h`：cbindgen 0.29.2 从真实 Rust 声明生成；不要手改。
- `lib/libagentsight_tool_marker.so`：供业务进程内新版 AgentArts SDK 使用的 ABI v2 marker。
- `examples/go/main.go`：Go/cgo 示例；`tests/capture.c`：C 拉取式消费示例。

当前产物为 Linux ARM64；amd64 要在对应架构的构建环境重新构建和验证，不能复用
ARM64 二进制。头文件不能保证任意 libc、内核或 CPython 构建兼容。

源码维护者在仓库根目录运行以下命令即可构建两个动态库和配套头文件。

```sh
make build-ffi
```

两个库均编译成功后，命令将 `libagentsight.so` 和 `libagentsight_tool_marker.so`
复制到 `agentsight-ffi/lib/`，头文件位于 `agentsight-ffi/include/agentsight.h`。
编译失败时，`lib/` 中的旧库会保留。请确认命令成功后再使用本次产物。

也可以分别构建和测试。单独构建时，marker 位于 `bpf/`，采集库默认位于
`agentsight-ffi/target/release/`，这些命令不会更新 `agentsight-ffi/lib/`。

```sh
make -C bpf libagentsight_tool_marker.so
cargo build --release --locked --manifest-path agentsight-ffi/Cargo.toml
cargo test --release --locked --manifest-path agentsight-ffi/Cargo.toml
```

需要 Rust 1.88+、Clang/BPF 工具链、make、libelf/zlib 开发文件。首次构建需要下载
Cargo.lock 中的依赖。`build.rs` 调用 `make ffi-core`，使用独立 PIC libbpf 归档，
并隐藏 C/libbpf 内部符号；不链接原 collector 或 agentsight-capture-core crate。
运行宿主不需要 Rust/Cargo。具体 ELF 依赖和校验和见交付包报告。

## 调用顺序与返回值

1. `agentsight_abi_version()` 与 `AGENTSIGHT_ABI_VERSION` 比较。
2. `agentsight_init(&handle)`：仅创建句柄，不采集。
3. `agentsight_set_config(handle, config_path)`：同步读取、严格校验并复制JSON配置；路径必须非空且绝对。
4. `agentsight_start(handle)`：启动发现线程；Jiuwen 尚未运行也可成功返回。
   再通过 `agentsight_get_stats()` 确认 `target_state == AGENTSIGHT_TARGET_READY`。
5. `agentsight_get_eventfd(handle)`：获取借用 FD，加入宿主 poll/epoll。
6. FD 可读后调用 `agentsight_poll_events(handle, events, capacity)`，直到返回 0。
7. 每个返回的事件调用且仅调用一次 `agentsight_free_event(event)`。
8. `agentsight_stop(handle)`，继续 poll 排空剩余事件，再 `agentsight_free(handle)`。

除版本、FD、poll 数量及 void free_event 外，函数成功返回 0，失败返回负 errno。
poll 返回非负事件数或负 errno。错误不会调用 exit/abort 或向宿主发送停止信号。

同进程可创建多个未启动句柄，但同一库实例只允许一个活跃采集实例（其余 start
返回 `-EBUSY`）。start 在运行状态下幂等。停止后必须排空队列，才能修改配置或
重新启动。重启重建 BPF maps，**不会恢复之前工具的绑定，也不会补采停止期间的行为**。

free 会先 stop 并丢弃尚未取出的队列数据；已取出的事件独立存活，可以在 handle
释放后调用 free_event，但必须在卸载 `.so` 前释放。所有对象都不得用宿主 free/delete
释放。借用 eventfd 不得自行 read/write/close，库在 poll_events 中确认和重新通知。
部分读取后 FD 保持可读；终止/后台失败也会通知，空队列不等于采集器仍健康。

## 线程、安全与错误

- init/start/stop/config 由库同步；推荐宿主串行管理生命周期，单消费者读取事件。
- free 不得与任何使用同一 handle 的调用并发；free_event 不得与使用该事件并发。
- 入口检查NULL/长度/路径/配置，但不能验证任意伪造指针、悬空指针或double-free；旧struct指针不是ABI v5受支持输入。
- fork 后继承的句柄拒绝调用；库曾初始化后，子进程必须 exec 才可重新使用该库。
- 不修改宿主 SIGINT/SIGTERM 处理、不重定向 stdout/stderr、不自动 sudo，不提高
  RLIMIT_MEMLOCK。缺权限或缺运行库应由宿主处理，降级为增强缺失。
- `agentsight_get_last_error(handle, buffer, capacity)` 复制到宿主缓冲区，不依赖
  thread-local，适合跨 OS 线程迁移的 cgo 调用。返回码是判定本次操作结果的依据；
  last_error 是可被其他线程或后台诊断覆盖的最近信息。
- Rust unwind panic 在 FFI/工作线程边界捕获；不能隔离 C 段错误、内存破坏、abort
  或进程级内存耗尽。库崩溃仍可能终止 ICAgent，线程并非进程故障隔离。
- Go不应把Go字符串/切片或未固定的Go指针留给后台线程。config_path用C.CString传入后可立即释放；
  JSON文件在set_config返回后可改删；poll输出指针数组使用C.malloc；事件内容复制到Go后释放。

## ABI v5 JSON配置与自动发现

本版移除公开`AgentsightConfig`，`agentsight_set_config`只接受JSON文件绝对路径。
**必须先确认库和配套头文件均为ABI v5并重新编译宿主**；不要尝试旧struct指针调用。
不再由ICAgent提供PID、Python路径、marker路径、四个偏移、struct_size/abi_version/event_mask。

JSON顶层只允许`events`、`queue_capacity`、`max_queue_bytes`、`discovery_interval_ms`、`procfs_root`。
**升级时同步替换 JSON 文件和采集库。** `events` 现在是必填的非空对象。旧数组返回 `-EINVAL`。
每个键开启一种事件，值为该事件独立的路径黑名单。未列出的事件关闭，`[]` 开启且不过滤。
将旧数组中的每个名称改成一个键，配上 `[]` 即可保留原采集范围。无默认黑名单。

```json
{
  "events": {
    "AGENTSIGHT_SELECT_FILE_OPEN": ["/usr/lib64/", "/etc/ld.so.cache"],
    "AGENTSIGHT_SELECT_FILE_READ": ["**/__pycache__/**"],
    "AGENTSIGHT_SELECT_FILE_WRITE": []
  }
}
```

[八类事件](examples/go/config.json)和[最小 open/write 示例](examples/go/config-open-write.json)
均使用空名单。[可选降噪示例](examples/go/config-noise-reduction.json)开启九类事件，
OPEN 和 READ 各配置相同的 18 条规则，其余七类不设过滤。规则覆盖系统运行库、语言环境、
时区配置、Python 依赖目录、`__pycache__` 和 `pyvenv.cfg`。在 `/sys/` 下仅精确过滤
`/sys/devices/system/cpu/online`，保留同目录的 `possible` 等文件。不按 `.pyc`、`.log` 或 `.tmp`
后缀过滤，名单外的独立字节码文件、日志和临时文件会保留。

其中 `/dev/null`、`/dev/zero`、`/dev/urandom` 和 `/dev/random` 为试用规则，
可从两份名单中同时移除，对照同一工具的事件量。工具主动访问名单内路径时，
成功、失败及写模式 OPEN 都会被过滤。排查依赖加载或访问失败时可将对应名单改为 `[]`。
匹配方式和错误处理见[接口说明第 4.2 节](docs/01-动态库接口说明.md#42-按事件过滤路径)。

- `procfs_root`：缺省或空串为`/proc`；必须是宿主PID视图且采集进程在宿主PID namespace。
- `discovery_interval_ms`：缺省或0为1000，非零允许100～60000；扫描不是零延迟发现。
- `queue_capacity`：缺省或0为1024，非零最大65536；`max_queue_bytes`缺省或0为16MiB，非零1024～1GiB。
- 配置文件最大64KiB，以O_NONBLOCK打开并确认regular file；读取/解析/校验全部成功后一次性应用。
- 失败保留旧配置；运行中或队列未排空返回`-EBUSY`。文件改删不影响已加载配置，无热更新。

完整字段定义和9个精确事件名称见[动态库接口说明](docs/01-动态库接口说明.md)。选择仍控制BPF源头，
保留必要的FD/关联辅助探针；更新仍需stop、drain、set_config、start。

库扫描进程实际映射的 `libagentsight_tool_marker.so` 并检查 marker 符号，选择唯一
独立业务根进程。fork 后继承 marker 的已观察子进程不成为新根；多个独立候选则
明确降级，不按名字/时间猜选。文件通过 `map_files` 固定到实际映射；无该权限时
回退 `/proc/PID/root`，仍必须核对设备号和 inode，无法确认就不挂载。

新版接入将 AgentArts SDK、marker ABI v2 与采集库配套升级。业务端在创建工具前启用
Jiuwen 观测和 AgentArts 注入，设置以下环境变量。ICAgent 的配置无需新增资源项，需同步 ABI v5 头文件并重新编译。

```sh
export agentsight_tool_enhancement_enabled=true
export agentsight_marker_library=/opt/agentsight/lib/libagentsight_tool_marker.so
```

- **MARKER=3**。采集库发现 `agentsight_tool_context_switch` 后，只挂载 marker 上的
  bind、switch、unbind、可用时的 `agentsight_tool_resource` 以及所需的系统调用等探针。SDK 在标准 asyncio 的调度边界
  选择当前工具，eBPF 按所属进程、原 Task 和 span ID 精确查找绑定。
  该路径不需要 `_asyncio`、`libpython` 私有符号或 Build ID。
- **旧 marker ABI v1**。兼容原来的 CPython 3.11 四符号解析（SYMBOLS=1）及双
  Build ID 匹配（BUILD_ID=2）。未知构建仍降级。旧插桩只会调用 bind/unbind，
  不能和新版 marker 混用，否则即使 READY 也可能没有事件。

新路径仍需按 Python 版本验证 SDK 调度钩子。详见[适配边界](docs/03-当前版本功能与边界.md)。
采集库不在 ICAgent 进程内执行目标 Python 或加载目标动态库。

`target_state` 为 IDLE / WAITING / ATTACHING / READY / DEGRADED。
RUNNING 只表示发现线程工作，不代表已经增强。库持续扫描、重试，进程退出或
同 PID exec 会通过内核 sticky 标记失效旧关联、卸载探针并重新发现；成功挂载增加
`target_generation`。重挂会有证据缺口，不恢复工具绑定，已入队证据保留原 ID。
扫描每批进程之间继续非阻塞读取采集缓冲区；增强模式在内核侧过滤无关 open/exec/exit，
业务中未绑定工具的 open 仅用于 FD 跟踪，不进入证据队列。

容器仅挂载 host `/proc` 但不共享宿主 PID namespace 尚不支持。私有 PID namespace
下的 `/proc` 自检不能证明看到了整台宿主机，部署端必须满足上述条件。首次扫描前
已成为孤儿的 fork 子进程无法仅靠映射还原来源；本期仍按一个节点一个业务根进程
的部署约定使用。marker 是协作标识，不是安全认证或租户隔离边界。

默认队列 1024 条/16 MiB。队列满时立即丢弃新证据并计数，不等待宿主腾出空间。
max_queue_bytes 约束排队的序列化数据和事件元数据，不是宿主 RSS 的上限；BPF maps、
ring buffer、解析临时内存和已交给宿主的事件不在此预算内。

## 事件及已有 span 的增强

仅向外返回具有有效且 sampled 的 `trace_id + parent_span_id` 的文件open/write/rename/
delete/truncate/read、目录create/delete及进程exec事件。ID在产生时由BPF快照。
JSON 保留 `agentsight_task_id`、`agentsight_bound_task_id`、
`agentsight_correlation_source`、路径、聚合计数、字节数及已采到的 syscall 结果。
不保证每个事件都有成功/失败结果：没有结果的操作不能被解释为已成功。

九类事件共用 `AgentsightEvent` 末尾的 `resource_id` 和 `resource_type`，分别映射为
`gen_ai.resource.id`、`gen_ai.resource.type`。值来自 Worker 的 `agent_resource_id` 和
`resource_type`，不写入 `payload_json`。新版 SDK 在每次工具绑定前声明启动时的资源信息。
每次挂载单独保存，已入队事件和子进程行为沿用原 Worker 的值。旧 ABI 2 marker 缺少可选入口、
或探针未声明资源时，两项为 `NULL`。声明时 ID 缺失则为 `NULL`，类型未配置时由 SDK 默认使用 `agent`。
两个指针只读，须在 `agentsight_free_event` 前判空并复制，见[接口说明](docs/01-动态库接口说明.md)。

接入方需创建一个**新的证据子 span**，复用 trace ID，以 parent_span_id 作为父 span，
分配新 span ID。不要重写、重新结束或重新上报已经结束的原 tool span。
按九类生成agentsight.file.*、agentsight.dir.*或agentsight.process.exec；本版保留各种open
访问模式，不套用旧只读过滤。文件逐次结果有返回值/errno和耗时；read/write按errno聚合，
包含0返回及失败。O_TRUNC可同时产生open/truncate语义，不能合计为两次调用。
工具解绑和进程退出会定向排出剩余读写，周期及 stop 仍排出全部余量。
EXEC 逐次报告加载结果。失败计时至返回，成功计时至退出或下一次成功 exec 的入口。
同一 PID 的多次调用应分别消费。路径和命令不完整时分别设置 filename_truncated 和 command_truncated。
详见[功能与边界](docs/03-当前版本功能与边界.md)，不重复创建LLM span或补造未知结果。

timestamp_ns 是内核 CLOCK_MONOTONIC；wall_time_ns 使用本机双时钟锚点估算 Unix
纳秒，可供宿主构造时间。duration_ns=0 表示未知。保留原始时间便于校准，不承诺
任意部署无 clock-skew。span 归属仅依赖 ID，绝不按时间窗口/路径/名称猜测。

## 统计与限制

get_stats 还返回目标状态/PID/启动代次、适配方式、扫描错误、挂载尝试/失败和卸载数。
`kernel_ring_dropped` 统计增强逐次文件结果及rename/exec/exit等路径的ring-buffer申请失败；
`supported_counters` 的 `AGENTSIGHT_STATS_KERNEL_RING` 位表明提供该项。
并返回生命周期状态、记录过滤/解析失败、入队/出队、队列满丢弃、序列化
丢弃、后台错误/诊断、排队量和已有聚合 map 溢出统计。聚合溢出是既有计数器的
尽力统计；**尚不覆盖全部 Task/context map 满、读取失败或关联失效**，
不能把全部已提供计数为零理解成“没有任何证据缺口”。

仍需考虑调度模型、标识复用、固定 map 容量、
后台任务、远程 MCP 等限制。本次没有增加通用生产化兼容性、脱敏或租户鉴权机制。
既有自动发现停止路径曾偶发超过测试10秒期限，后续成功不能排除间歇延迟；本任务不修复该风险，
不承诺stop硬时限，宿主应在可等待的生命周期线程执行停止并保持handle/库有效。
路径和命令行可能敏感，接入方应在上报前实施过滤/脱敏。

## 验证与接入状态

`src/tests.rs` 覆盖 API、队列、通知、ID/sampling 和所有权；`tests/api.c` 检查
动态加载、符号、失败清理、fork 防护及宿主信号/资源限制；`tests/header.cpp`
检查 C++ 布局与调用。`tests/test_live.py` 在独立测试目录使用正式 LocalFunction/
callback 和真实 BPF 检查 ID、四种关联来源、异常、重启及关闭增强对照，不访问 Jaeger。
进程分段、命令截断和定向排出见[离线生命周期专项](docs/05-端到端验证步骤.md#5-离线生命周期专项)。

`tests/test_discovery.py` 验证延迟加载、同 PID exec、fork/已观察孤儿排除、进程重启
和多根歧义。新版 marker 的发现不要求加载 asyncio。可用独立 ELF 副本验证改变 Build ID 后仍能采集。

Go示例在交付目录中可执行`GO111MODULE=off go run ./examples/go`，无参数只验证ABI/生命周期；
真实采集使用`-capture -seconds 30 -config examples/go/config.json`，最小选择可换成`config-open-write.json`。
它不是ICAgent插件实现。另有tests/e2e-go与test_jaeger_e2e.py进行公开ABI到OTLP/Jaeger验证，
使用正式Jiuwen callback而非手工marker绑定。**ICAgent内部接线、x86_64、cgroup
多容器隔离和生产性能必须由后续集成测试验证**。实际通过项以随包测试报告为准。

替换头文件或 `.so` 后，应在示例/宿主包目录中强制重新编译（例如 `go build -a`）；
Go 的构建缓存可能未感知包目录外的 C 头文件变化。出现
`stats buffer too small` 时先检查配套头文件和缓存，不应忽略返回码继续读结构体。
