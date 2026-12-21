# LAN Mesh · 局域网协作网

DeepSeek Harness（DSH）的局域网对等协作插件：同一内网的电脑可加密互通，共享任务进度、查看/继续远端会话，把项目交给另一台电脑的智能体续作。支持**快照交接**和**发起方本机托管的 Git 协作**两种模式。Host-only，通过 `lan_mesh` 工具使用。适配 DSH `0.3.0-rc.4`，当前版本 **v0.2.0**。

## 特点

- **对等，无主从**：同一插件包、同一套动作；任意节点都能发起和接收委派、续聊、同步与拉回。
- **每台电脑安装一次同一插件**：不需要分别安装发送端/接收端；每台 DSH 各自加载一次即可。
- **自定义共享口令**：各节点设置相同的用户口令（至少 12 字符），保存在 DSH 凭据库，可随时更换。
- **自动发现 + 单侧配对**：同一局域网通过带 HMAC 的 UDP 广播互相发现；手动 `add_peer` 会在对端自动反向登记（v0.1.2+），无需两边重复添加。
- **发起方托管 Git**：发起方本机保存裸仓库，双方各自拥有独立 Git 工作区；提交通过加密 LAN 通道同步，不依赖 GitHub、SSH 服务或 Git daemon。
- **只读网络检查**：`check_network` 检查监听、发现、防火墙/本地网络权限与对端可达性，不修改系统设置。

## 安装

1. 下载 [release/dsh-lan-mesh-0.2.0.zip](release/dsh-lan-mesh-0.2.0.zip) 并解压，或在每台电脑克隆本仓库。
2. 在 DSH 打开 **Plugins → Add plugin**，选择解压出的 `dsh-lan-mesh` 目录（或本仓库目录）。
3. 防火墙按需允许入站 TCP `47821`、UDP `47822`（仅可信局域网）；macOS 如弹出本地网络/防火墙提示请允许。可先运行 `check_network` 确认。

## 快速开始

### 1. 设置相同的自定义口令

推荐在启动 DSH 前设置环境变量，避免口令进入聊天记录：

```powershell
$env:DSH_LAN_MESH_SECRET = 'your-own-long-passphrase'
```

也可在每台电脑的 DSH 会话中发送：`用 lan_mesh 执行 set_secret，把我自定义的口令设为 <口令>。`

> 使用 `set_secret` 时口令会作为工具参数进入会话记录；请使用专用非敏感口令，勿在回复中复述。

### 2. 确认连通

```text
用 lan_mesh 执行 check_network，检查内网权限。
用 lan_mesh 刷新节点。
```

自动发现不可用时：`用 lan_mesh 添加节点 http://192.168.1.20:47821`（`add_peer`）。任一侧添加成功后 `mutual: true` 表示双向登记完成。

### 3. 把项目交给另一台电脑的智能体

在项目工作区中发送：

```text
用 lan_mesh 把当前项目交给 <节点名>：同步源码，在对方电脑创建 DSH 工作区并启动智能体，构建并测试后汇报结果。
```

`delegate` 会同步工作树、登记远端工作区、创建/恢复会话并投递任务，返回 `projectId`、`sessionId`、`jobId`。之后：

- 查看进度：`用 lan_mesh 查看协作进度`（`list_progress`）。
- 继续指导：`用 lan_mesh 向 <节点> 的会话 <sessionId> 发送：...`（`message_session`，只发提示，不同步文件）。
- 本机源码更新后继续同一会话：再次 `delegate` 并传同一个 `sessionId`。
- 拉回改动：`用 lan_mesh 把项目 <projectId> 的改动拉回来`（`pull_project`）。
- 手动共享进度：`report_progress`，可更新任务状态、百分比和备注。

### 4. 双机同时开发：Git 模式（推荐）

快照 `delegate`/`pull_project` 适合“一侧交接、另一侧构建/续作”的交替流程；若两台电脑要同时改代码，用下面的本地 Git 流程（不需要上传 GitHub）：

1. **发起方托管仓库**：在已完成 `git init` 且至少有一次提交的项目中运行 `git_host`（可指定 `branch`，默认当前分支）。插件在 `$DSH_HOME/lan-mesh/repos/<repoId>.git` 建立裸仓库并推入当前分支，返回 `repoId`；发起方原项目仍是本地工作区。
2. **对端建立本地工作区**：对端运行 `git_clone`（传 `node`，`repoId` 可省略如果对方只有一个仓库），在自己电脑的 `workspaceRoot` 下得到自己的本地克隆，并登记为 DSH 工作区。不会与发起方共用目录。
3. **各自开发并提交**：双方用正常 `git switch -c <分支>`、`git commit`、`git merge`/`rebase`。例如 Mac 用 `mac/native`，Windows 用 `win/core` 或 `feature/*`。
4. **推送提交**：`git_push` 把本机已提交的当前分支（或 `branch` 指定分支）送到发起方裸仓库；只接受 fast-forward 更新，不会覆盖对方已推送的提交。未提交文件不会被推送。
5. **拉取与集成**：
   - 当前分支可安全快进且工作区干净：`git_pull` 直接 fast-forward。
   - 分支不是当前分支、工作区有未提交改动、或历史分叉：只把对端分支取到 `refs/remotes/lanmesh/<branch>` 并返回状态，不动当前文件。
   - 发起方要合并 Mac 分支：`git_pull` 传 `branch: "mac/native"` 拉取，再用本地 `git merge refs/remotes/lanmesh/mac/native` 合并；有冲突用 Git 正常解决，提交后 `git_push` 更新 `main`，Mac 再 `git_pull`。

Git 模式的提交以标准 Git bundle 通过插件的认证加密 RPC 传输；默认上限沿用 `maxArchiveBytes`（48 MiB）。发起方离线时无法推送/拉取，但两边本地仓库仍可继续开发，恢复网络后再同步。`git_host` 不会自动 `git add`/`commit`；工作区有未提交改动时会提示，只托管已提交历史。Git 模式提交什么就传什么，**不会**套用快照模式的凭据过滤，提交前请自行检查 `.gitignore` 与敏感文件。

## 动作

| `action` | 作用 |
|---|---|
| `status` | 本机节点、监听/发现状态、缓存节点与计数 |
| `check_network` | 只读检查：口令、LAN 接口、TCP 监听自检、UDP 发现、OS 防火墙/本地网络权限、对端可达性及修复建议 |
| `set_secret` / `forget_secret` | 保存自定义口令并启动网络 / 删除口令并停止网络 |
| `add_peer` / `remove_peer` | 添加节点（自动反向登记，v0.1.2+）/ 移除节点；移除后不会被发现广播自动加回 |
| `refresh_peers` / `list_nodes` | 刷新 / 列出已知节点 |
| `list_sessions` | 查看本机或远端 DSH 会话目录；`node: "local"` 只看本机 |
| `report_progress` / `list_progress` | 共享任务看板；聚合远端任务状态与最近答复摘要 |
| `sync_project` | 只同步项目快照到远端工作区，不启动智能体 |
| `delegate` | 同步 + 创建/恢复远端会话 + 把任务交给远端智能体 |
| `message_session` | 仅向已有远端会话发后续提示，不同步文件 |
| `pull_project` | 把远端项目改动拉回原目录，带冲突检测 |
| `git_host` | 发起方把已提交的本地 Git 仓库托管为本机裸仓库并记录本地工作区，返回 `repoId` |
| `git_clone` | 对端从发起方托管的仓库创建自己的本地 Git 工作区和分支 |
| `git_push` | 把本地已提交分支经加密 Git bundle 推到发起方裸仓库；非 fast-forward 会被拒绝 |
| `git_pull` | 从发起方仓库拉取分支；安全时 fast-forward，否则只 fetch 到 `refs/remotes/lanmesh/<branch>` |

## 冲突处理

快照应用使用三方哈希（上次基线、目标当前文件、来向快照），默认不覆盖冲突：

- `onConflict: "abort"`（默认）：有冲突时不改任何文件，返回冲突路径。
- `prefer_source`：让**来向快照**覆盖接收端冲突文件；覆盖前备份。
- `prefer_target`：保留**接收端**冲突文件并跳过这些路径。

`sync_project`/`delegate` 的接收端是对端电脑；`pull_project` 的接收端是本机。检测到冲突时智能体应先列出路径并说明哪台电脑会胜出，得到确认后再选择 `prefer_source`。备份位于接收端的 `$DSH_HOME/lan-mesh/backups/<projectId>/<时间戳>/`。

## 数据与安全

- **传输**：AES-256-GCM 加密，HMAC-SHA256 请求签名，时间戳+nonce 防重放；UDP 发现包也带签名。
- **信任范围**：同口令节点互信；任何持有口令的节点都能向其他节点派发任务、同步项目，远端智能体按自身权限执行。请仅在可信内网使用并保护好口令。
- **快照模式同步范围**：当前工作树，不是 Git 历史；不跟随符号链接；排除 `.git`、`node_modules`、虚拟环境、常见缓存，以及 `.env`、`*.pem`、`*.key`、`npmrc` 等凭据类文件。Git 仓库的 `.gitignore` 生效。
- **Git 模式**：传输正常 Git 提交/分支/合并；只允许 fast-forward 推送，不覆盖历史；发起方裸仓库是权威副本，发起方离线时双方仍可在本地提交，但不能交换提交。提交内容由你控制，插件不筛选。
- **限制**：快照模式是交替工作流，不是实时挂载；大文件按配置跳过，已同步文件变得过大时会以 `snapshot_incomplete` 拒绝推送以避免误删；任务状态来自会话 `turn/end`，同一会话并发任务的映射是近似的；远端审批仍需在远端处理。
- **不包含**：公网穿透/中继、离线队列、独立 Web 管理页、自动提权或自动修改防火墙。

## 可选配置

插件行的 `config` 可设置：`name`（节点名）、`host`（默认 `0.0.0.0`）、`port`（`47821`）、`discovery`（`true`）、`announcePort`（`47822`）、`announceMs`（`15000`）、`workspaceRoot`（`~/DSH-Mesh`）、`dataDir`（`$DSH_HOME/lan-mesh`）、`secretEnv`（`DSH_LAN_MESH_SECRET`）、`maxFileBytes`（8 MiB）、`maxArchiveBytes`（48 MiB）、`maxUncompressedBytes`（192 MiB）、`maxFiles`（20000）、`maxPayloadBytes`（128 MiB）、`rpcTimeoutMs`（15000）、`pushTimeoutMs`（120000）。`host` 用 `127.0.0.1` 时仅本机可连。

## 验证

```powershell
node --test tests/*.test.mjs
```

共 31 项测试：30 通过，1 项（Windows 非特权环境创建目录符号链接）跳过。覆盖加密与重放、归档与敏感文件过滤、三方冲突、网络检查、单侧配对、自动发现、双向委派与拉回，以及发起方托管 Git 的 clone、并行分支、push/pull、fast-forward、非快进拒绝和历史分叉检测。

已在 Windows x64 与 macOS arm64 真机验证：自动发现、双向认证 RPC、插件远程自更新、`add_peer` 的 `mutual: true`、真实 `delegate` 工作区/会话创建、Mac 智能体写文件、`message_session` 续聊及两次 `pull_project` 拉回。

v0.2.0 Git 模式也已在真机跑通：Windows 发起方 `git_host` 托管本机裸仓库；Mac 智能体用 `git_clone` 建立独立本地工作区，在 `mac/live-test` 分支提交并 `git_push`；Windows `git_pull` 取回该分支、本地 Git 合并后推送 `main`；Mac 切回 `main` 再 `git_pull` 快进到同一提交，并确认双方文件都在。临时测试口令与测试网络已清理；尚未验证正式项目编译/签名/公证为 macOS 应用、开启 macOS 防火墙或跨 VLAN 场景。
