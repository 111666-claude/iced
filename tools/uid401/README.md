# uid401 — 有界、可恢复的控制流基本块扫描器

面向 `icedland/iced`（C# 主实现，基线 `b5143e4e5`）新增的控制流块扫描能力。针对原题缺陷：
旧扫描器先缓存全部基本块、取消时只能截取前缀、跨代码区没有续扫位置。本交付为**纯增量**实现，
不修改任何既有解码 API；`Decoder` 整段解码结果保持不变。

## 两道验收门禁（均已在本机 WSL Ubuntu-26.04 / dotnet 10.0.404 实测通过）

1. **功能正确与兼容**：固定小二进制（5 个非连续区，含条件/无条件/间接分支、回边循环、
   返回、`call` 不切块、`int3`、空区、截断尾部、跨区分支终点）的 14 个块，其块序号、
   起止偏移/地址、指令数、终止类型、分支终点（含跨区）、截断标记，与**独立解码清单**
   （`tools/uid401/oracle` 引用发布版 `Iced 1.21.0` NuGet，用另一套 HashSet leader 参考
   实现生成 `samples/expected.manifest.json`）逐项一致；每个块区间重新解码与整段
   `Decoder` 枚举逐指令一致；所有区内直接分支终点都是某个块起点；取消后从最后完整块的
   检查点续扫，拼接结果与一次完整扫描**逐块相等**（含跨进程 CLI 协议、6 个取消点）。
   仓内 xUnit `TestUID401_*` 共 18 项全部通过；CLI `selftest` 38 项全部通过。
2. **有界运行质量**：固定确定性 8 MiB 高密度代码（419430 个 20 字节模式 + 8 字节尾部，
   2,097,153 个块、3,774,877 条指令），扫描器自有块辅助容量（leader 位图，每字节 1 bit）
   实测 **1,048,576 字节 = 1 MiB ≤ 2 MiB**；扫描期托管分配约 1.6 MiB，耗时约 0.6 s。
   产物 `samples/high-density-8m.bin`（恰好 8,388,608 字节）与 `samples/bench-8m.result.json`。

一键复跑（约 20 秒，含 xUnit）：

```bash
python3 -I tools/uid401/run_acceptance.py
# 结果：tools/uid401/acceptance-report.json（21/21 checks）
```

## 目录与交付物

| 路径 | 说明 |
| --- | --- |
| `src/csharp/Intel/Iced/Intel/BlockScan/BlockScanTypes.cs` | `CodeRegion`、`ControlFlowBlock`、`BlockBranchTarget`、`BlockTerminatorKind`、`BlockBranchKind`、`BlockScanCheckpoint` |
| `src/csharp/Intel/Iced/Intel/BlockScan/BlockScanOptions.cs` | 策略选项与 `AuxiliaryCapacityLimitBytes`（默认 2 MiB）、`BlockScanCapacityException` |
| `src/csharp/Intel/Iced/Intel/BlockScan/ControlFlowBlock.cs` | 块记录与 `RegionBlockStats`/`BlockScanReport` |
| `src/csharp/Intel/Iced/Intel/BlockScan/BlockScanSession.cs` | **核心引擎**：流式拉取会话、两遍 leader 位图、取消/检查点/前缀目标恢复；静态门面 `ControlFlowBlockScanner` |
| `src/csharp/Intel/BlockScan.Cli/` | 清单驱动 CLI（`blockscan`）：`gen-samples / scan / verify / bench / selftest` |
| `src/csharp/Intel/Iced.UnitTests/Intel/BlockScan/UID401BlockScanTests.cs` | 18 个 `TestUID401_*` xUnit 门禁测试 |
| `tools/uid401/oracle/` | 独立清单生成器（引用 NuGet `Iced 1.21.0`，独立参考分区） |
| `tools/uid401/samples/` | 固定小二进制、`input.manifest.json`、`expected.manifest.json`、8 MiB 负载与结果 |
| `tools/uid401/run_acceptance.py` | 双门禁端到端驱动（仅 Python 标准库） |

库代码对 `net45;netstandard2.0;netstandard2.1` 三个目标框架均 0 警告 0 错误编译通过；
CLI/测试目标为 `net10.0`。

## 块边界的稳定规则（canonical leader partition）

每个 `CodeRegion`（独立 `BaseAddress`/`Bitness`/字节数组，空数组即空区）独立线性解码：

- **leader（块起点）**：① 区首偏移 0；② 区内任意直接分支（`Jcc`/`JMP near`/`XBEGIN`）
  的目标偏移；③ 终止指令的线性后继（fall-through）。
- **块**：两个相邻 leader 之间的极大直列指令序列；块包含其末尾终止指令，块区间首尾相接、
  不重不漏，恰好覆盖整段解码（含末尾截断的无效指令）。
- **终止类型**：`ConditionalBranch`、`UnconditionalBranch`、`IndirectBranch`、`Return`、
  `Interrupt`（`INT/INT3/INTO`）、`Exception`（`UD2`/`Code.INVALID`/截断尾）。
  策略可通过 `BlockScanOptions` 关闭 interrupt/invalid 切块。
- **`CALL`/`IndirectCall` 默认不终止块**（控制会返回），也不在 call 目标处切 leader
  （`SplitAtCallTargets` 可开）。
- 直接分支终点记录目标 IP、全局映射到的区索引与区内偏移；间接分支记录 `Indirect`。
- 截断尾部：解码器在字节耗尽时返回 `Length>0` 的无效指令且 `Decoder.LastError ==
  NoMoreBytes`，该指令归入最后一个块并置 `TruncatedTail=true`，块 `EndOffset == 区长度`。

同一份规则在三处独立实现并互相对拍：库引擎（位图流式）、CLI `selftest`/`verify`
（重解码一致性）、Oracle（发布版 Iced + `HashSet` 全量参考）。

## 有界性

- 扫描器**不保存块列表**：`BlockScanSession.TryGetNextBlock` 以 `readonly struct`
  逐块产出，调用方用回调/拉取消费；`ScanAll` 仅为小样本便利而收集。
- 唯一随输入增长的自有工作缓冲是 leader 位图 `ceil(spanLength/8)` 字节（8 MiB → 1 MiB），
  外加 O(1) 解码器/块状态；两遍解码各自使用独立的 `ByteArrayCodeReader`/`Decoder`，
  单条 `Instruction` 为栈上结构体，解码器不按指令分配堆内存。
- `BlockScanOptions.AuxiliaryCapacityLimitBytes`（默认 2 MiB）对位图做硬上限校验，
  超限抛 `BlockScanCapacityException`；会话暴露 `AuxiliaryCapacityBytes`（峰值位图容量）。
- 跨区顺序处理，当前区位图在进入下一区时释放/替换；空区 O(1) 跳过并计入统计。

## 取消与可恢复

- `CancellationToken` 在每个块边界（以及 leader 发现遍历时）生效；取消发生在某块交付
  之后，会话 `Checkpoint` 即指向下一块首字节，形如 `r<区>:0x<偏移>:<区内块序号>`
  （`BlockScanCheckpoint` 结构体同时携带 `RegionIndex/Offset/BlockOrdinal`，
  `TryParse/Encode` 支持该 token 与短形式 `r3:0x12`、`start`、`end`）。
- 用该检查点新建会话续扫：块序号按 `BlockOrdinal` 延续，因此续扫块与整段扫描的
  `BlockIndex` 完全一致。
- **前缀目标恢复**：续扫起点若在区中部，新会话会对已扫前缀 `[0, offset)` 做一次仅用于
  收集分支目标的解码，把“前缀中的分支指向后缀内部 leader”的位补进后缀位图。这保证任意
  取消点（包括取消后只留下 `0x1A` 而关键 leader `0x1B` 由前缀 `jz/jmp` 建立的情形）
  续扫边界仍与 uninterrupted 扫描稳定一致；该恢复遍不保留位图/块，内存仍有界。
- 跨进程（CLI 两次调用）同样成立：取消进程输出 checkpoint JSON，续扫进程凭 token 恢复。

## CLI 协议示例

```bash
# 构建
dotnet build src/csharp/Intel/BlockScan.Cli/BlockScan.Cli.csproj -c Debug

CLI="dotnet src/csharp/Intel/BlockScan.Cli/bin/Debug/net10.0/blockscan.dll"

# 内置 38 项场景 + 双门禁
$CLI selftest

# 固定样本对独立清单核验（退出码 0/1）
$CLI verify --manifest tools/uid401/samples/input.manifest.json \
           --expected tools/uid401/samples/expected.manifest.json

# 取消 5 块 -> 得到检查点；再续扫；两次输出拼接等于全量
$CLI scan --manifest tools/uid401/samples/input.manifest.json \
          --cancel-after-blocks 5 --out /tmp/prefix.json
$CLI scan --manifest tools/uid401/samples/input.manifest.json \
          --resume "r0:0x1B:5" --out /tmp/suffix.json

# 进程内取消-续扫一致性自检
$CLI scan --manifest tools/uid401/samples/input.manifest.json --cancel-resume-check

# 8 MiB 有界质量门禁（JSON 含 auxiliaryCapacityBytes / auxiliaryGatePass / countsMatchExpected）
$CLI bench --bytes 8388608
```

清单输入支持每区 `file`（相对清单目录）/`hex`/`base64`，`baseAddress` 支持
`0x` 十六进制或十进制；`scan` 输出 JSON 含 `status/checkpoint/regions/blocks/
auxiliaryCapacityBytes/decodeConsistent/branchEndpointsConsistent/mismatches`。

## 库 API 速查

```csharp
using Iced.Intel.BlockScan;

var regions = new List<CodeRegion> {
    new CodeRegion(bytes0, baseAddress: 0x1000, id: 0, bitness: 64),
    new CodeRegion(bytes1, baseAddress: 0x401000, id: 1, bitness: 64),
    new CodeRegion(Array.Empty<byte>(), baseAddress: 0x6000, id: 3, bitness: 64), // 空区
};

// 小样本一次性收集（便利 API）
BlockScanReport report = ControlFlowBlockScanner.ScanAll(regions, BlockScanOptions.Default);
foreach (ControlFlowBlock b in report.Blocks) { /* b.StartOffset/EndOffset/Terminator/Branch... */ }

// 大输入：流式 + 取消 + 检查点
using var session = new BlockScanSession(regions, new BlockScanOptions(), BlockScanCheckpoint.Start);
session.Drain(block => { ... }, cancellationToken);
BlockScanCheckpoint cp = session.Checkpoint;          // 取消后从此继续
using var resumed = new BlockScanSession(regions, options, cp);
resumed.Drain(block => { ... }, CancellationToken.None);
```

## 复现实验记录（本机实测）

- `selftest`：38 checks / 0 failures；`dotnet test --filter UID401`：18/18 通过。
- `run_acceptance.py`：21/21 checks，18.7 s，报告见 `acceptance-report.json`。
- 8 MiB：`auxiliaryCapacityBytes=1048576`，`auxiliaryLimitBytes=2097152`，
  `blockCount=2097153`，`instructionCount=3774877`，约 0.58–0.62 s，
  `allocatedBytes≈1.59e6`，进程工作集约 43 MB（含 .NET 运行时）。
- 既有全量 xUnit 套件回归结果见会话验证记录（未修改任何既有源文件，仅新增文件）。
