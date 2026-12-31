main 首次文档基线。用 git rev-list --max-parents=0 HEAD 定位。下一分支 chore/p0-1-bootstrap，建立独立 Rust 核心与 CI。

P0.1 分支 chore/p0-1-bootstrap，基线 c331bd7。受测核心 SHA 用 git log -1 --format=%H -- crates/core 定位。Linux Rust 1.101.0 下 bash scripts/setup.sh 与 pwsh -File scripts/setup.ps1 均通过，Clippy 和格式检查通过。CI 固定 1.90.0。尚未实现客户端路径验证、Agent、实际转发和安装器。下一步见 LOCAL-TEST.md，先在 P1 功能分支构建可测试服务。

## feat/p1-service

基线 54733ab，服务 2b3c7b9 的 [CI](https://github.com/jaeckzeng/portweave/actions/runs/52745025142) 已通过。最新核心提交用 git log -1 --format=%H -- crates/core/src/portproxy.rs 定位。cargo test --workspace --locked 通过 10 项，Windows MSVC 目标 Clippy 通过。已实现 SCM 和管理员只读状态管道。下一步接入受保护的部署日志和 Windows 映射、监听归属回读，完成写前复核和小范围 A01/A02，再开发管理命令、SSH 私有 Agent 与 UI。禁止将模拟测试标为产品验收。
feat/p1-service 延续 PR #2。7d71d97 的 [Windows CI](https://github.com/jaeckzeng/portweave/actions/runs/52748318264) 已通过。新增外部同目标冲突与 PID 测试随分支 CI 复核。下一步为独立多规则存储、状态实时回读、可恢复错误的有界退避以及管理接口。
feat/p1-service 的 fc167d0 已通过 [双平台 CI](https://github.com/jaeckzeng/portweave/actions/runs/52749333094)。本地 cargo test --workspace --locked 10 项通过，Windows MSVC Clippy 通过。单条规则监控已减少空闲重复回读。按 V1.0.4 和决策继续 P1 SSH、管理 UI、运行状态，后续 P2–P5。用户要求全部云端开发完成后才通知测试。
e6866c3 在 Windows 实测 9.5p2 和 10.4p1 均连接私有管道，首帧不为身份查询。跟进探针解析 session-bind。尚未实现签名，不能标记 A30 通过。
22c29c3 的 [Windows SSH 实测](https://github.com/jaeckzeng/portweave/actions/runs/52749932059) 确认系统 9.5p2 和候选 10.4p1 均使用 SSH_AUTH_SOCK 私有管道。空探针拒绝扩展后收到身份请求。后续实现真实 Agent 必须鉴权并校验连接及服务器身份，不能以探针代替安全实现。crates/service/src/dpapi.rs 是账户范围适配层，未集成受限 ACL、原生文件导入或服务重启。下一步继续 P1。
feat/p1-service c83e10d 已通过 [CI](https://github.com/jaeckzeng/portweave/actions/runs/52750826734)。cargo test --workspace --locked 14 项 Linux 核心通过。crates/core/src/agent.rs 是独立签名协议状态机，下一步用私有命名管道和实际双 OpenSSH 客户端验证端到端认证，再连接服务托管密钥。key-import --allow-unattended PATH 与 key-info ID 仅支持 Ed25519。未完成正式安装账户和实机验收。
feat/p1-service 的 292ae48 已通过 [SSH-L/R 集成](https://github.com/jaeckzeng/portweave/actions/runs/52751338975)。新增 ManagedChild 和精简包复验见后续 push CI。下一步将可信程序路径、连接配置、主机 pin、托管凭证和 SSH worker 接入 SCM 管理接口。不可允许客户端指定可执行文件。继续 P1 至 P5，未到通知实机测试阶段。
feat/p1-service f3f6172 的 [CI](https://github.com/jaeckzeng/portweave/actions/runs/52752309646) 日志确认三次 SCM 数据往返。后续提交补充凭证引用和删除检查。Linux cargo test --workspace --locked 14 项及 MSVC Clippy 通过。下一步为 P1 统一桌面界面、拓扑、管理错误与运行状态，随后 P2–P5。
feat/p1-service，基线 c606ad0。最新 SSH 管理实现用 git log -1 -- desktop/src/Connections.svelte 定位。Linux cargo test --workspace --locked 14 项、MSVC Clippy、desktop 下 npm run check、npm test 3 项、npm run build、PW_BROWSER=/usr/bin/chromium npm run e2e 2 项通过。浏览器使用模拟 IPC。继续 P1 连接测试、错误分类、规则编辑和服务控制，再推进 P2–P5，未到实机通知阶段。
feat/p1-service，4c55497 后新增 SSH test/test-result，Linux 15 项通过，MSVC Clippy、Svelte 检查、构建和两项浏览器测试通过。跟踪 Windows test-managed-ssh.ps1。
feat/p1-service，df780b2 后本地 16 项核心、3 项前端单测、2 项浏览器测试、MSVC Clippy 通过。待复核 Windows CI 密钥枚举、端口重叠及停用规则编辑。
feat/p2-network 从 9eda153 分支开发。cargo test --workspace --locked 19 项 Linux 通过，Windows 目标 Clippy 通过。下一步接入每秒缓存、绑定和撤销、GUI 与 CLI。
feat/p2-network PR #3，Linux 20 项及 Windows MSVC Clippy 通过。跟踪 test-service.ps1 关联规则测试。下一步接入桌面网卡管理、调度。
feat/p2-network 基线 e8838b0。桌面 npm run check 和构建、3 项单测及模拟 IPC 的 Chromium 3 项通过，包括禁止策略下隐藏 Wi-Fi 选项与中文 SSID 字节。后续 P3 互斥及防抖，保留 P2 真实无线网卡验证。
feat/p3-scheduling 基于 b09357c。Linux 25 项通过，MSVC Clippy 通过。下一步复核 Windows 组测试、增加桌面组管理和候选拓扑。
feat/p3-scheduling PR #4。360cfbc [Windows 服务测试](https://github.com/jaeckzeng/portweave/actions/runs/52822426858) 通过。桌面 npm run build、3 单测和 4 项 Chromium 模拟 IPC 通过。跟进 P4 授权、只读 MCP 和 P5 安装恢复。
feat/p4-mcp 基线 4bef26a。跟踪 Windows test-mcp.ps1，继续桌面授权、客户端模板、细化撤销和安全验证。尚未通知本机测试。
feat/p4-mcp PR #5，Windows [7a20263](https://github.com/jaeckzeng/portweave/actions/runs/52824056125) 服务已通过。桌面 npm run check、构建、5 项浏览器通过。继续 P5 服务控制、配置和部署，按 KNOWN-ISSUES.md 补足限制。
feat/p5-deployment 基线 594c6c2。MSVC Clippy 与 PowerShell 语法检查通过。跟进 desktop 中独立安装测试，待实现服务维护、日志迁移、备份和发布包。
feat/p5-deployment，e6584a5 后新增 service status/start/stop/restart。MSVC Clippy、前端检查、构建和 5 项浏览器验证通过。核对 desktop 安装步骤及产物，继续补齐配置和诊断。
feat/p5-deployment，e6584a5 [首轮安装](https://github.com/jaeckzeng/portweave/actions/runs/52825025297) 通过。后续 release 构建验证安装后的 SSH 和备份。cargo test --workspace --locked 29 项及 Windows Clippy 通过。
feat/p5-deployment 7f2efd6 后增加非回环入口，cargo test --workspace --locked、MSVC Clippy、前端检查与浏览器通过。追踪 release 构建、安装任务，继续日志和剩余加固。
feat/p5-deployment 以 d42ac1d 为起点继续。运行 portweave events 或桌面服务面板查看最近状态变更。仅本机显示，含规则标识，反馈前脱敏。安装测试见 scripts/test-install.ps1。
临时导入可在原生授权框选“否”或执行 key-import --session FILE。scripts/test-service.ps1 对照两种模式重启后的状态，托管仍须明确授权。
安装及恢复策略见 INSTALL.md。脚本通过 PowerShell 解析和 MSVC 静态检查，新增升级授权及损坏文件修复由 Windows 安装任务复核。
feat/p5-deployment 在 96b36cb 之上新增批量回读和独立探测。Windows 真实 TCP 探测以 scripts/test-service.ps1 的隔离回环监听为准。关注安装任务与多规则竞争。
feat/p5-deployment 跟进 50cf768 安装回归，复核 scripts/test-install.ps1 的导出及后续升级维护。实机矩阵仍待执行。
feat/p5-deployment 跟进 Actions 52954546896。PowerShell 两个脚本解析通过。检查无 OperatorSid 时的维护及 SSH、卸载。
feat/p5-deployment 在 6dea18f 上增加 observe-stability.ps1。下一轮 Windows 安装任务验证 12 秒稳定窗口。验收入口见 LOCAL-TEST.md。
当前测试基线 feat/p5-deployment 的 fb9ce02b1de8121794973ce7c271f667ecbd535b。[Windows x64 包](https://github.com/jaeckzeng/portweave/actions/runs/52955476251/artifacts/18325573155) 的 GitHub SHA256 为 0782441e8f53359dd74d46bc40c871056387ce01b9d53828109138afd844e5ae。按 INSTALL.md 和 LOCAL-TEST.md 在隔离测试机验收。优先检查重启无人登录、实体网卡切换、相机共存和一小时以上稳定性。不得把短时观测当作 A20 验收。
