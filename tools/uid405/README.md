# UID405 — 控制流块图循环分类修复（Rust / iced-x86）

题面要求修复“把所有无条件跳转都累计为循环”的分类边界，并保证截断/非法流
只影响未确认后缀、已验证前缀可重试读取。实现位于 iced-x86 主 crate：

- 生产代码：`src/rust/iced-x86/src/control_flow/mod.rs`
  - `analyze_bytes` / `analyze_function`：用未改动的 `Decoder` 解码，收集
    leader（函数入口、所有直接分支目标、终止指令的下一地址），切出带绝对
    起止与所属函数的 `BlockInfo`，构造 `EdgeInfo`，用确定性迭代 DFS 灰点
    回边扫描识别循环。
  - 分类边界：回边（图中闭合环的边）→ `LoopBackEdge`；同函数内不闭合环的
    直接跳转 → `ForwardJump`；目标落在别的声明函数区间 →
    `CrossFunctionIllegal`（内容诊断，不是 `Err`）；`ret/iret/...` 所在块 →
    `BlockRole::Return`，不产生跳转/循环计数。绝不凭单条跳转的地址大小
    下结论——夹具里的非法跨函数跳转同时也是向后地址跳转。
  - `ControlFlowSession`：按函数表顺序确认；干净函数只分类一次并进入
    `confirmed()`；截断在覆盖不足处停在当前函数，`feed` 补齐后只重建该
    函数；非法目标是粘性 blocker，`retry()`/重复 `process()` 只读缓存，
    `graphs_built()` 不变；失败状态不会像旧实现那样在重试时翻成 Completed。
- 独立块图预言机 + 全量门禁：`src/rust/iced-x86/tests/uid405_control_flow.rs`
  （9 个测试；预言机用指令索引切块 + 传递可达性判环，与生产的 leader 集 +
  DFS 回边是两条独立路径；另有手写规范清单锁定精确值；对 0..=76 每个截断
  点做穷举）。
- 可运行 CLI 自检：`src/rust/iced-x86/examples/control_flow_report.rs`
  （`selftest` 12 项，可写 JSON；`report` 输出完整报告 JSON）。

## 固定小二进制

`build_fixture.py` 是确定性的标签编码生成器（仅标准库），产物在
`samples/`：

- `control-flow-fixture.bin`：76 字节 x86-64 镜像，基址 `0x1000`
  （SHA-256 记录在 `control-flow-layout.json`）。
- 四个函数区间：

| 函数 | 区间 | 覆盖的边界 |
|---|---|---|
| `f_loop` | `0x1000–0x101B` | 无条件后向 `jmp 0x100E`（真回边，0x1015）、条件前向 `jge 0x1017`、返回块 |
| `f_forward` | `0x101B–0x1032` | `je 0x102D` 与无条件前向 `jmp 0x102D` 共用同一 join（重复目标）、返回块 |
| `f_straight` | `0x1032–0x103B` | 纯直线指令 + `ret`，只有返回块 |
| `f_cross_bad` | `0x103B–0x104C` | `jmp near 0x1032`（E9 rel32）合法编码但目标是 `f_straight`，非法跨函数目标；尾部仍有返回块 |

规范结果（由测试中的独立预言机与手写清单双重固定）：4 函数、10 块、
31 条指令；1 个循环（header `0x100E`，回边 `0x1015→0x100E`）；3 条前向
跳转边（其中无条件 1 条，即 `0x102B→0x102D`）；1 条非法跨函数
（`0x1044→0x1032` → 函数 2）；4 个返回块；1 个重复目标 `0x102D`
（入边 0、2）。

## 一条命令跑完整验收

```bash
python3 -I tools/uid405/run_acceptance.py
```

脚本依次：重新生成夹具并校验哈希 → `cargo test --test
uid405_control_flow`（9 测试）→ `cargo run --example control_flow_report
-- selftest --json tools/uid405/samples/selftest.result.json`（12 检查）
→ 校验 JSON 与规范摘要，写 `tools/uid405/acceptance-report.json`。退出码
0 表示两项门禁全部成立。

也可以单独跑：

```bash
cargo test --manifest-path src/rust/iced-x86/Cargo.toml --test uid405_control_flow
cargo run --manifest-path src/rust/iced-x86/Cargo.toml --example control_flow_report -- selftest
cargo run --manifest-path src/rust/iced-x86/Cargo.toml --example control_flow_report -- report
python3 -I tools/uid405/build_fixture.py   # 重新生成 samples/ 下夹具
```

## 状态生命周期语义（门禁 2 对照）

- 空输入 + 空函数表：`analyze_bytes` 返回全零报告；session 直接
  `Complete`。
- 直线代码、单 `ret`、自跳 `EB FE`、前向跳过 `EB 01 90 C3` 都有专门
  相邻用例。
- 截断矩阵：对 `FIXTURE[..cut]`（cut=0..=76）各建一个 session，断言
  已确认函数恰好是区间已完整覆盖的前缀（cut=76 时最后一个函数因非法
  目标不确认），且每个已确认 `FunctionReport` 与完整分析的对应函数
  逐字段相等；每次重试快照相等、`graphs_built` 不增加。
- 分块：1 字节块与 7 字节块喂入，边喂边 `process`，结果与整缓冲一致。
- 续读：60 字节（`f_cross_bad` 只有首字节）时确认前 3 个函数；追加
  剩余 16 字节后只构建第 4 个函数，得到非法 blocker，前缀引用与计数
  不变，再重试无变化。
