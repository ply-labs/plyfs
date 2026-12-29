# PlyFS 托管空目录（Managed Workspace Root）架构与实施规划

- **状态**: 架构评审通过（4 票赞成 / 1 票有条件赞成），待确认后进入实施
- **基线版本**: `plyfs@ca40bed`
- **适用平台**: Linux (FUSE3) / Windows (WinFsp 主推，Dokany 2 备选；Writable CowGit 刻意不回退 ProjFS)

## 1. 设计目标与产品定位

日常单仓库使用场景下，`cowgit` 已经足够轻量；但 `env`（依赖环境隔离、lockfile 基线匹配、跨 worktree 秒级复用）如果要求用户手动记忆 `capture / seal / bind / resolve`，心智负担过高。

本规划通过四项核心机制，将 `env` 彻底下沉为“看不见的后台分层底座”，同时让人与 AI Agent 各自获得最优体验：

1. **托管空目录一步到位**：用户只需在空目录执行一次 `cowgit workspace init <empty-dir>`，后续在该目录内 `clone` / `import` / `worktree add` 零参数自动享受生态识别、lockfile 基线匹配与 scratch 绕过。
2. **显式、常驻、无锁风险的逃生通道**：用户任何时候都能肉眼看到如何脱离 VFS 回到普通原生文件和原生 Git，且不依赖 FUSE/WinFsp 驱动运行。
3. **纯 MIT 符号链接安全的后台 `env` 底座**：默认使用纯 MIT 的 `erofs` / `squashfs-zstd` 打包（毫秒级、原生支持 symlink、Linux/Windows 通吃），摆脱对 `mkdwarfs` 的硬依赖；所有后台沉淀严格 fail-open，绝不阻塞前台写操作。
4. **AI Agent MCP 一等公民编排**：补齐 MCP 工具链与自动生态挂载，让没有心智负担的 AI Agent 把 `env` 快照、基线复用、离线抢救全部用满。

## 2. 关键跨前端边界设计（空目录、逃生说明位置与 Windows 占用恢复）

### 2.1 架构选择：原生父目录 + 子条目挂载（而非把根目录本身挂成 VFS）

不同操作系统与文件系统前端对挂载点目录的要求存在根本差异：

| 平台 / 前端 | 挂载点前置要求 | 说明 |
| :--- | :--- | :--- |
| **Linux FUSE3** | 目录**必须存在**且为空 | 标准 POSIX 挂载点语义 |
| **Windows Dokany 2** | 目录**必须存在**且为空 | 卸载异常时可能残留空目录或悬空重解析点 |
| **Windows WinFsp** | 路径**必须不存在** | WinFsp 自行创建重解析点，目录已存在会报 `STATUS_OBJECT_NAME_COLLISION` |
| **Windows ProjFS** | 不用于可写 CowGit | `cowgit_engine_win.cpp` 刻意禁用，避免读时水合污染 |

**结论**：`cowgit workspace init <dir>` 初始化的是一个**真实的原生文件系统目录**（例如 `~/dev-ws/` 或 `D:\dev-ws\`），根目录本身**不挂载 VFS**；根目录内仅保存 `.cowgit/` 元数据与常驻逃生文档，真正的 VFS 挂载发生在子条目（`~/dev-ws/<repo>`、`~/dev-ws/<repo>-wt1`）上。

这样做的好处：
- 各前端“目录必须存在 vs. 必须不存在”的差异完全收口在子条目的 `prepare_mountpoint_for_mount(mp, remove_dir)` 中（`remove_dir = (frontend == "winfsp")`），`workspace init` 在全平台行为 100% 一致。
- 工作区根目录天然可靠，即使所有挂载守护进程全部崩溃，根目录和逃生说明依然原生可读。

### 2.2 逃生说明文件放在哪里？（避免“读说明反而锁死挂载点”）

把 `_COWGIT_NOT_MOUNTED.txt` 放进**子挂载点目录内部**在 Windows WinFsp 下存在一个隐蔽陷阱：如果用户打开 `D:\dev-ws\my-repo\_COWGIT_NOT_MOUNTED.txt` 查看恢复方法（例如用记事本或资源管理器进入该目录），句柄就会锁住 `D:\dev-ws\my-repo\`；用户随后执行 `cowgit recover` 时，WinFsp 因无法删除该目录而恢复挂载失败。

**分层放置策略**：
1. **工作区根目录常驻 `ESCAPE_HATCH.txt`（非隐藏、原生文件）**：
   - 位于 `D:\dev-ws\ESCAPE_HATCH.txt`（真实原生目录，永不作为挂载点）。
   - 无论子仓库是挂载还是卸载，永远肉眼可见、永远不会被挂载覆盖、永远不会锁死任何子挂载点。
   - 内容包含：当前工作区存储位置、无需驱动的离线抢救命令（`cowgit salvage` / `plyfs-rescue`）、一键退回原生 Git 的命令（`cowgit escape` / `cowgit restore`），以及断电与 64 KiB 聚合写刷盘边界说明。
2. **子挂载点卸载态哨兵策略（按前端区分）**：
   - **Linux FUSE3 / Windows Dokany 2**：可继续在子目录内保留 `_COWGIT_NOT_MOUNTED.txt`，挂载前删除文件保留空目录即可。
   - **Windows WinFsp（托管工作区内默认）**：**不在子挂载点路径内创建目录和哨兵文件**，保持挂载点路径不存在，直接避免“用户点进去看说明导致无法重挂”的自锁；如用户需要单条目未挂载提示，改为写同级平铺文件 `my-repo.NOT_MOUNTED.txt`（挂载成功时删除），绝不占用 `my-repo\` 目录本身。

### 2.3 Windows 下目录被占住无法删除时的 4 级恢复阶梯

当 Windows 上某个进程（PowerShell `cd`、VS Code 终端、资源管理器、杀软扫描）仍占用目标挂载点导致 WinFsp 无法删除路径时，按以下 4 级阶梯处理：

1. **L1 预防（默认零自锁）**：托管工作区内的 WinFsp 子条目不在挂载点内放哨兵文件，逃生说明统一放在原生根目录 `ESCAPE_HATCH.txt`。
2. **L2 原子移走 / POSIX 语义解链（无需用户介入）**：
   - 当 `RemoveDirectoryW` 返回 `ERROR_SHARING_VIOLATION` (32) / `ERROR_DIR_NOT_EMPTY` (145) / `ERROR_ACCESS_DENIED` (5) 时，优先尝试：
     - **POSIX Delete 语义**（Win10 1709+ NTFS `SetFileInformationByHandle` + `FileDispositionInfoEx` / `FILE_DISPOSITION_POSIX_SEMANTICS`）：对以 `FILE_SHARE_DELETE` 打开的目录/文件可立即腾出原路径名，旧句柄关闭后自动回收。
     - **同卷原子挪移（Parking）**：`MoveFileExW(mp, ".cowgit/quarantine/<id>-<ts>")`，若仅子文件被轻量句柄占用而目录可重命名，立刻腾出原路径供 WinFsp 挂载，并在后台/下次 `recover` 时清理隔离目录。
3. **L3 精准定位占用者（已具备 Restart Manager 底座）**：
   - 当目录被终端 `CWD` 等不可删除句柄硬锁时（`RemoveDirectoryW` 与 `MoveFileExW` 均失败），通过 `cowgit_engine_win.cpp` 现有的 `describe_mountpoint_lock_holders(mp)`（Windows Restart Manager）输出精确的 `PID + 进程名`（如 `pwsh.exe (PID 12345)`、`Code.exe (PID 8820)`）及一行解除提示（如 `cd ..` 或关闭对应标签页）。
4. **L4 不断流降级挂载（面向紧急恢复与 AI Agent）**：
   - 若用户/Agent 急需继续工作且无法立即关闭占用进程，提供两种显式降级路径：
     - **备选前端接管**（仅当空目录被 CWD 占用且本机装有 Dokany 2 时）：支持 `--frontend dokan` 直接挂载到现有空目录，无需删除目录。
     - **替代路径 / 盘符挂载**：`cowgit recover --fallback-path`（挂载到 `my-repo.recovered` 或临时盘符），挂载同一份 `upper.slab` 与 lower，原路径登记待清理，确保工作不中断。

## 3. 代码基线审计结论

1. **托管目录与逃生通道**：
   - `cowgit workspace init` (`src/cowgit/cowgit_main.cpp:1509–1539`) 仅创建 `.cowgit/`，未生成根目录 `ESCAPE_HATCH.txt` 与工作区级策略文件。
   - `cowgit restore` (`cowgit_main.cpp:3621–3741`) 目前只接受 `EntryKind::Repo`，无法一键还原 worktree 或整个托管工作区。
   - 离线无驱动抢救底座已就绪：`cowgit salvage` (`cowgit_main.cpp:981–1170`) 与 `plyfs-rescue` (`src/cli/plyfs_rescue_main.cpp:1–120`) 均基于 `O_RDONLY` 的 `make_slab_backend_readonly` 解析 `PLYSLAB3`（128B 双槽 Superblock + CRC32 `SLB2` WAL + RS(255,223) ECC）。需在文档与逃生操作中明确 64 KiB 聚合写刷盘边界，并在 `escape`/快照前强制 `fsync`。
2. **后台 `env` 底座**：
   - `tools/plyfs_env_store.py:23–27` 的 `_check_type` 遇到符号链接会抛异常，会直接打断 `node_modules/.bin` 与 `.venv`。
   - `env seal` 依赖 `mkdwarfs`（Linux 环境常缺），且不接受 `--lockfile`、不写 `lockindex/<sha256>.json`。
   - 纯 MIT `erofs` / `squashfs-zstd` 原生支持 symlink、打包耗时 5–6ms、Linux/Windows 双端可用，适合作为默认后台打包器。
3. **运行时子挂载热替换**：
   - `OverlayStore::lower_` 在 `OverlayStore::open()` 后不可变 (`src/unionfs/overlay_store.cpp:489`)，仅 `add_scratch_mount()` 在 `std::shared_mutex` 下动态修改且未接入 UDS。
   - `OverlayControlThread --control-sock` (`src/frontends/fuse3/plyfs_fuse_overlay_main.cpp:277–404`) 已具备 `PING`/`SNAP_*`/`UPPER_DIRTY_LIST` 与 `fuse_invalidate_path`，可扩展热插拔控制命令。
4. **AI Agent MCP 编排**：
   - `src/cowgit/cowgit_mcp.cpp`（30 个工具）中，`create_mcp_sandbox` (`:687`) 与 MCP `worktree_add` (`:1436`) 绕过了 `resolve_auto_env_matches` 与 `detect_ecosystem_profiles`。
   - 缺少 `workspace_init`、`env_inspect`、`env_resolve`、`env_capture`、`salvage`、`restore` 6 个核心 MCP 工具。

## 4. 四波次实施路线

### Wave 1 — 托管空目录一步初始化 + 显式逃生通道 + Windows 防锁恢复
- **文件归属**：`src/cowgit/cowgit_store.h/.cpp`、`src/cowgit/cowgit_main.cpp`、`src/cowgit/cowgit_engine_win.cpp`
- **核心改动**：
  - 升级 `cowgit workspace init <empty-dir>`：创建原生父目录、`.cowgit/workspace.toml`（`managed_root = true`、`auto_env = true`、`env_format = "auto"`、`default_upper = "slab"`、`auto_seal_threshold_mb = 50`）以及常驻原生文件 `ESCAPE_HATCH.txt`。
  - 托管工作区内 `clone` / `import` / `worktree add` 默认自动启用 `--env auto` + 生态识别 + scratch 绕过。
  - 扩展 `cowgit restore` 并新增 `cowgit escape` 别名，支持单 repo / 单 worktree / `--workspace` 一键 flush 并无损还原为原生文件与 `.git`。
  - Windows WinFsp 托管子条目默认不在挂载点目录内写 `_COWGIT_NOT_MOUNTED.txt`（改用父目录 `ESCAPE_HATCH.txt` + 可选同级 `*.NOT_MOUNTED.txt`）；`prepare_mountpoint_for_mount` 补齐 POSIX Delete / 同卷 Parking 隔离 + Restart Manager 进程提示 + `--fallback-path` 降级。
- **验收门禁**：Linux (`tests/local/`) 与 Windows (`tests/rightnow/`) 全绿；模拟 Windows 目录被占用时的 L2/L3/L4 恢复路径通过单元测试与集成验证。

### Wave 2 — 纯 MIT 符号链接安全的后台 `env` 底座
- **文件归属**：`tools/plyfs-env.py`、`tools/plyfs_env_store.py`、`src/cowgit/cowgit_profiles.h/.cpp`、`src/cowgit/cowgit_main.cpp`
- **核心改动**：
  - 修复 `plyfs_env_store.py` 的 `_check_type` 符号链接处理；为 `seal` 补齐 `--lockfile` 与 `lockindex/<sha256>.json` 写入。
  - 将后台默认格式切换为 `auto`（优先纯 MIT `erofs` / `squashfs-zstd`，`mkdwarfs` 降级为可选高压缩档位）。
  - 在 `cowgit run` 结束与空闲巡检时，对超过阈值（默认 50 MiB）且尚未入库的依赖目录异步后台打包并写入 `lockindex`，严格 fail-open。
- **验收门禁**：含软链接的 `node_modules/.bin` 与 `.venv` 自动沉淀并被新 worktree 零参数秒级命中。

### Wave 3 — `plyfs-fuse-overlay` 运行时 UDS 子挂载热替换（独立隔离波次）
- **文件归属**：`src/unionfs/overlay_store.h/.cpp`、`src/frontends/fuse3/plyfs_fuse_overlay_main.cpp`
- **核心改动**：
  - 将 `OverlayStore::lower_` 改造为受 `std::shared_mutex` 保护的 `std::shared_ptr<LowerSource>`，新增 `attach_submount` / `detach_submount` / `list_submounts`，切换前强制 flush 64 KiB 聚合缓存；存在活跃写句柄时安全返回 `EBUSY` 走 fail-open。
  - `OverlayControlThread` 新增 `SUBMOUNT_ATTACH` / `SUBMOUNT_DETACH` / `SUBMOUNT_LIST` 并调用 `fuse_invalidate_path`。
- **止损护栏**：若并发压测发现任何内核 dentry 陈旧或竞态风险，立即降级为“下次重挂生效 + `cowgit status` 提示”，不阻塞 Wave 1/2/4 交付。

### Wave 4 — AI Agent MCP 一等公民编排与跨端回归闭环
- **文件归属**：`src/cowgit/cowgit_mcp.cpp`、`tests/`
- **核心改动**：
  - `create_mcp_sandbox` 与 MCP `worktree_add` 接入 `resolve_auto_env_matches`、`detect_ecosystem_profiles` 与 `materialize_scratch_submounts`。
  - 新增 `workspace_init`、`env_inspect`、`env_resolve`、`env_capture`、`salvage`、`restore` 6 个 MCP 工具，返回结构化 JSON（含逃生路径与基线命中状态）。
- **验收门禁**：Linux FUSE3 + Windows 远端通道全套端到端回归通过。

## Wave 5: Dev Drive Cache Redirection & Opt-In Metadata-Only LLM Assessment

- **Dev Drive Positioning (Zero Friction Default)**:
  - A managed workspace behaves as a local Dev Drive (`llm_safety_audit: false` by default).
  - `cowgit workspace env [dir] [--shell sh|powershell|json]` and MCP `workspace_env` emit pure-artifact cache redirection variables (`XDG_CACHE_HOME`, `MAVEN_ARGS=-Dmaven.repo.local=...`, `GRADLE_USER_HOME`, `NPM_CONFIG_CACHE`, `PNPM_STORE_DIR`, `PIP_CACHE_DIR`, `UV_CACHE_DIR`, `GOMODCACHE`, `GOCACHE`, `SCCACHE_DIR`, `CCACHE_DIR`) into `<ws>/.cowgit/caches/`, leaving host credentials (`~/.m2/settings.xml`, `~/.ssh`, `~/.npmrc`, `~/.cargo/credentials.toml`) untouched on the native filesystem.
- **Opt-In Metadata-Only LLM Assessment (Never Reads Passwords)**:
  - Toggle explicitly via `cowgit workspace audit --enable|--disable` (or `--llm-audit on|off` at `workspace init`).
  - `plyfs-env audit-meta` / MCP `env_audit_meta` inspects directory metadata strictly via `scandir`/`lstat` (`content_read: false`) without opening or reading any file contents, letting an LLM return a JSON classification policy (`{exclude, scratch, seal}`) enforced by `plyfs-env capture|seal --policy-file <plan.json>`.
- **Sensitivity Boundary**:
  - Supported: exclude on seal, native passthrough (`share_ignored`), and lossless `cowgit escape` restoration.
  - Explicitly out of scope: ECC/Reed-Solomon error correction codes, encrypted secret vaults, or managed credential backup.
