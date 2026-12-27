# LAN Mesh · 局域网协作网

DeepSeek Harness（DSH）的局域网对等协作插件：同一内网的电脑可加密互通，共享任务进度、查看/继续远端会话，把项目交给另一台电脑的智能体续作。支持**免口令的设备批准配对**、**登录同一 DeepSeek 账号自动配对（v0.3.3+）**、**快照交接**和**发起方本机托管的 Git 协作**。适配 DSH `0.3.0-rc.4` 至 `0.4.0-rc.1`（`engines.dsh: ^0.3.0-rc.4 || ^0.4.0-rc.1`），当前版本 **v0.4.1**。

> v0.4.0 适配 DSH 0.4.0 的 workspace-environment 变更：DSH 0.4 的 `Workspace` 不再有 `path`，插件改用 `workspaceRegistry.environments.mainDirectory(workspace.defaultEnvironmentId)` 读取主目录，同时保留旧版 `workspace.path` 回退，同一份代码兼容 0.3 与 0.4。v0.4.1 修复 DSH 冷启动时 WebServer 晚于插件挂载导致 `/dsh-lan-mesh/*` 面板接口 404 的问题。

## 特点

- **对等，无主从**：同一插件包、同一套动作；任意节点都能发起和接收委派、续聊、同步与拉回。
- **每台电脑安装一次同一插件**：不需要分别安装发送端/接收端；每台 DSH 各自加载一次即可。
- **自定义共享口令**：各节点设置相同的用户口令（至少 12 字符），保存在 DSH 凭据库，可随时更换。
- **蓝牙式配对（v0.3.2+，自动弹窗）**：侧边栏新增 **设备配对** 面板。在任意一端点“请求配对”，另一端会**自动弹出配对确认窗口**，核对 6 位确认码并点 **允许**，即可建立每设备专属密钥；以后免口令连接，可单独解除配对。批准按钮只在界面中，不提供给智能体工具。v0.3.2 修复了客户端面板初始化时作用域错误导致按钮不显示的问题。
- **同账号自动配对（v0.3.3+）**：两台电脑登录**同一个 DeepSeek 账号**时，不再需要任何点击——节点用账号 ID 派生的锚点互相证明，匹配即自动完成同一套 X25519 密钥交换。锚点**从不上网传输**，账号 ID 也不出现在广播和配对包里；非同账号、未登录、或走非内网地址的设备一律回落到人工“允许”。面板顶部显示账号指纹与一键“暂停自动配对”。
- **自动发现 + 单侧配对**：同一局域网通过带 HMAC 的 UDP 广播互相发现；手动 `add_peer` 会在对端自动反向登记（v0.1.2+），无需两边重复添加。
- **发起方托管 Git**：发起方本机保存裸仓库，双方各自拥有独立 Git 工作区；提交通过加密 LAN 通道同步，不依赖 GitHub、SSH 服务或 Git daemon。
- **只读网络检查**：`check_network` 检查监听、发现、防火墙/本地网络权限与对端可达性，不修改系统设置。

## 安装

### 用 DSH 命令安装（推荐）

`dsh plugin` 会把包安装到指定 profile（桌面版通常是 `desktop`，Web 版通常是 `web`；请换成你实际的 profile 名）。Windows PowerShell 如果找不到 `dsh`，把命令里的 `dsh` 换成 `dsh.cmd`。

从 **npm** 安装（不固定版本，使用 npm 的 latest）：

```powershell
dsh plugin --profile desktop add dsh-lan-mesh
```

从 **GitHub** 安装（不固定标签，使用仓库默认分支最新提交）：

```powershell
dsh plugin --profile desktop add github:ichiryu0021/dsh-lan-mesh
```

安装后等待 Profile 重新组合；如果没有自动启用，在 DSH 的 **Plugins** 页面启用 **LAN Mesh**（或重启 DSH）。更新时重新执行对应命令即可；npm 安装也可以在 **Plugins** 页面点 **Update**。npm 包页面：https://www.npmjs.com/package/dsh-lan-mesh 。

### 手动 ZIP 安装

1. 下载 [GitHub Release v0.4.0 的 ZIP](https://github.com/ichiryu0021/dsh-lan-mesh/releases/download/v0.4.0/dsh-lan-mesh-0.4.0.zip)（发布前可先 `npm pack` 本仓库，或使用仓库内 `release/` 目录的 ZIP）并解压。
2. 在 DSH 打开 **Plugins → Add plugin**，选择解压出的 `dsh-lan-mesh` 目录（或本仓库目录）。
3. 防火墙按需允许入站 TCP `47821`、UDP `47822`（仅可信局域网）；macOS 如弹出本地网络/防火墙提示请允许。可先运行 `check_network` 确认。
4. 也可运行 `npm pack dsh-lan-mesh@0.4.0` 获取 npm 发布包，解压后选择插件目录。

Release 页面：https://github.com/ichiryu0021/dsh-lan-mesh/releases/latest

## 快速开始

### 1. 设备配对（推荐，无需口令）

1. 两端更新到 v0.4.0 后，先看 DSH 左侧边栏底部的 **设备配对**（LAN Mesh）按钮。
2. 在 A 电脑打开面板，在“发现的设备”里找到 B，点 **请求配对**；也可在“按地址配对”输入对方 `http://IP:47821`。
3. B 电脑会**自动弹出确认窗口**，显示待确认请求、设备名/IP 与 6 位确认码；核对无误后点 **允许**（或拒绝）。A 端会自动完成配对并出现在“已配对设备”。如果手动关闭了弹窗，待确认期间侧边栏按钮会高亮并带数字徽标，可再次点开。
4. 配对后两端直接使用专属密钥通信，不需要组口令；不再需要时在面板里 **解除配对**。
5. 首次批准前，未配对设备除了配对握手外不能调用主 RPC。确认码建议和对方屏幕核对。身份密钥保存在凭据库，设备配对密钥保存在受保护的 LAN Mesh 数据目录。

#### 同账号自动配对（v0.3.3+，默认开启）

两台电脑**登录同一个 DeepSeek 账号**后，上面第 2、3 步不再需要：

1. 两端都升级到支持同账号配对的版本（v0.3.3+，当前 v0.4.1）并确认已登录同一账号（`check_network` 里 `account_anchor` 显示 `pass`，两端 **账号指纹** 相同）。
2. 保持 DSH 运行即可。UDP 发现收到同锚点设备后，由 nodeId 较小的一方自动发起配对，另一端自动批准；**两端都会在几秒内出现在“已配对设备”里**，条目带 **自动** 标记。
3. 手动点 **请求配对** 同样会自动完成，返回结果直接是 `paired` 而不是 `pending`。

自动配对只在同时满足以下条件时发生：两端 `autoPair` 未关闭、两端账号锚点匹配、来源地址是私网（`10/8`、`172.16/12`、`192.168/16`、`169.254/16`、`127/8`、`fc00::/7`、`fe80::/10`）、且未被“解除配对”抑制；10 分钟窗口内最多自动批准 8 次。任何一条不满足都退回人工 **允许** 流程，跨账号设备永远看不到对方的账号 ID。

关闭方式：面板顶部 **暂停自动配对**（可带分钟数自动恢复），或在插件 `config` 里设 `"autoPair": "off"` 只允许人工批准。智能体无法开启或关闭它。

### 可选：旧版共享口令模式

推荐在启动 DSH 前设置环境变量，避免口令进入聊天记录：

```powershell
$env:DSH_LAN_MESH_SECRET = 'your-own-long-passphrase'
```

未配对设备可通过兼容的共享口令模式连接。在每台电脑的 DSH 会话中发送：`用 lan_mesh 执行 set_secret，把我自定义的口令设为 <口令>。`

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
| `pair_request` / `pair_status` | 发起配对请求（同账号自动完成，跨账号需对方在侧边栏点“允许”）/ 只读查看待配对、已配对、发现的设备与账号锚点状态；批准、拒绝、解除配对、暂停自动配对只在界面中操作 |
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
- **同账号自动配对的信任模型**：锚点是 `SHA-256(域标签|账号 ID)` 的前 16 字节，配对包只携带 `HMAC(锚点, nodeId|公钥)` 形式的标签，因此账号 ID 与锚点本身都不会离开本机，链路上抓到的包也无法被搬到第三台设备复用。它的强度等于“账号 ID 不可被内网邻居猜到”：DSH 没有提供账号服务端签发的设备证明，插件也就不假装拥有一种。若你担心同内网存在他人已知你账号 ID，或需要更强的隔离，把 `autoPair` 设为 `off` 回到人工核对 6 位确认码；自动配对额外受私网地址、每分钟级速率限制（10 分钟窗口 8 次）与“解除即抑制”三层约束，且解除配对后该设备必须重新人工允许。
- **快照模式同步范围**：当前工作树，不是 Git 历史；不跟随符号链接；排除 `.git`、`node_modules`、虚拟环境、常见缓存，以及 `.env`、`*.pem`、`*.key`、`npmrc` 等凭据类文件。Git 仓库的 `.gitignore` 生效。
- **Git 模式**：传输正常 Git 提交/分支/合并；只允许 fast-forward 推送，不覆盖历史；发起方裸仓库是权威副本，发起方离线时双方仍可在本地提交，但不能交换提交。提交内容由你控制，插件不筛选。
- **限制**：快照模式是交替工作流，不是实时挂载；大文件按配置跳过，已同步文件变得过大时会以 `snapshot_incomplete` 拒绝推送以避免误删；任务状态来自会话 `turn/end`，同一会话并发任务的映射是近似的；远端审批仍需在远端处理。
- **不包含**：公网穿透/中继、离线队列、独立 Web 管理页、自动提权或自动修改防火墙。

## 可选配置

插件行的 `config` 可设置：`name`（节点名）、`host`（默认 `0.0.0.0`）、`port`（`47821`）、`discovery`（`true`）、`pairing`（`true`）、`autoPair`（`account`，可设 `off` 关闭同账号自动配对）、`announcePort`（`47822`）、`announceMs`（`15000`）、`workspaceRoot`（`~/DSH-Mesh`）、`dataDir`（`$DSH_HOME/lan-mesh`）、`secretEnv`（`DSH_LAN_MESH_SECRET`）、`maxFileBytes`（8 MiB）、`maxArchiveBytes`（48 MiB）、`maxUncompressedBytes`（192 MiB）、`maxFiles`（20000）、`maxPayloadBytes`（128 MiB）、`rpcTimeoutMs`（15000）、`pushTimeoutMs`（120000）。`host` 用 `127.0.0.1` 时仅本机可连。

## 验证

```powershell
node --test tests/*.test.mjs
```

共 45 项测试：44 通过，1 项（Windows 非特权环境创建目录符号链接）跳过。覆盖加密与重放、归档与敏感文件过滤、三方冲突、网络检查、设备批准配对与撤销、自动发现、双向委派与拉回、发起方托管 Git、配对后无共享口令的加密 RPC，以及同账号自动配对：锚点派生与比对不泄露账号 ID、私网地址门控、同账号免点击完成、跨账号仍需确认码、未登录与 `autoPair: off` 回落人工、后台自动发起、解除配对后的抑制与人工解禁、运行时开关、`check_network` 的锚点上报；v0.4.0 另覆盖 DSH 0.4 无 `Workspace.path` 的环境式工作区目录解析，并保留旧版回退；v0.4.1 覆盖 WebServer 晚于插件挂载的冷启动路由注册。

**向后兼容**：账号标签是配对包里的新增字段，不参与原有身份签名，因此 v0.3.3 与 v0.3.2 仍可互相**手动**配对；只有自动完成需要两端都升级。一端已解除配对的设备，在另一端仍保留旧密钥时按原有语义处理（需先在本机解除或重新允许）。

已在 Windows x64 与 macOS arm64 真机验证：自动发现、双向认证 RPC、插件远程自更新、`add_peer` 的 `mutual: true`、真实 `delegate` 工作区/会话创建、Mac 智能体写文件、`message_session` 续聊及两次 `pull_project` 拉回。

v0.2.0 Git 模式也已在真机跑通：Windows 发起方 `git_host` 托管本机裸仓库；Mac 智能体用 `git_clone` 建立独立本地工作区，在 `mac/live-test` 分支提交并 `git_push`；Windows `git_pull` 取回该分支、本地 Git 合并后推送 `main`；Mac 切回 `main` 再 `git_pull` 快进到同一提交，并确认双方文件都在。临时测试口令与测试网络已清理；尚未验证正式项目编译/签名/公证为 macOS 应用、开启 macOS 防火墙或跨 VLAN 场景。

v0.3.0 免口令配对于 2026-12-22 在 Windows + macOS 真机验证：两端升级并清除旧共享口令后，Windows 发起配对请求、Mac 在侧边栏“设备配对”面板核对 6 位码并点击“允许”；配对完成后 Windows 在无共享口令的情况下通过专属密钥成功刷新对端在线状态，重启/重载插件后配对仍然有效。UI 视觉效果与无障碍未做截图级验收。
