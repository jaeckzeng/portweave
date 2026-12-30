# PortWeave · P0 需求及上游审查
> P0 历史记录。后续确认的独立实现及 SSH 方案见 [决策记录](DECISIONS.md)。

## 基线与范围

依据用户原件 PortWeave-Requirements.md V1.0.4，SHA-256 为 `b17f46918f4e98d5edf560dd02efa99906564ae4637a9ae1aa98f7ff7cbcdcb1`。本报告独立于四个仓库，未改需求。文中行号对应固定提交或原件，建议项未形成新的产品决定。

[Tunnel Pilot v2.5.0 源码](https://github.com/kalfian/tunnel-pilot/tree/461a74c4e23f56ca40dda2b988f4e12f884fcb6c) 与检查时远程默认 HEAD 一致，也是本次获取的最高版本标签。package.json 与 src-tauri/Cargo.toml 一致标为 2.5.0。

**结论**　可推进独立工程准备。保留 Rust、Tokio、Tauri 2 和 Svelte 作为候选技术栈。建议独立实现 Windows 服务、转发及授权核心。暂缓移植上游源码、图标和品牌资源。

## 许可核查

[README 第 331–333 行](https://github.com/kalfian/tunnel-pilot/blob/461a74c4e23f56ca40dda2b988f4e12f884fcb6c/README.md#L331-L333) 明示 MIT。两个包清单均未发现 license 字段。版本树未找到 LICENSE 或 COPYING，已拉取历史的根 LICENSE* 路径和标准 MIT 授权首句检索均未命中。Cargo 作者字段为 Kalfian。现有声明有参考价值，缺少可随代码分发的完整上游许可和版权文本。复用前取得覆盖该提交的文本或权利人确认，留存依据并核对第三方资产。随附 Windows OpenSSH 和 DLL 另行固定来源、版本、校验值、许可证及更新责任。未完成全部传递依赖合规审计。

## 源码证据与复用界限

下列 Rust 路径相对 src-tauri/src。

| 范围 | 实现证据 | PortWeave 处理建议 |
|---|---|---|
| 桌面与后台 | Cargo.toml 的 gui 默认特性及 server 特性区分桌面和 CLI。tauri-build.yml 含 windows-latest。ops/mod.rs:1 将操作从 Tauri 解耦，src/lib/transport.ts 区分桌面调用与 Web 调用 | 参考操作分层、事件订阅及列表交互。只由 SCM 服务部署，GUI/CLI 经同一受限本地接口。禁止把上游 Web 管理调用用于 MCP |
| CLI 与守护 | cli/server.rs:22 使用 UnixListener。cli/client.rs:324 非 Unix 直接报错。lib.rs:21 仅在 Unix 且启用 server 时编入 daemon，daemon/service.rs 处理 systemd、launchd | 保留命令语义，新增 SCM 生命周期、单实例和本地 Named Pipe，按调用身份限制操作，拒绝远端管理 |
| SSH | ssh/engine.rs:531 本地绑定，forward.rs:111 direct-tcpip。client.rs:39、391、404 有主机密钥验证、公钥和密码认证。reconnect.rs:15 指数退避 1–60 秒。health.rs 为 3 秒统计推送 | 可参考退避、失败分类和 it_tests.rs。未发现远端转发请求和回调或 SOCKS5 实现。SSH-R 需新增，SOCKS5 无首版新增承诺。统计推送不能承担 1 秒统一状态采集 |
| 存储 | state/models.rs:56 每规则持有主机、用户、私钥路径和端口。storage/config_file.rs:101 起加载和保存各类配置，另有 migration、backup。credentials/backend.rs 使用 keyring，fallback.rs 有明文后备 | 拆分规则、连接、凭证和服务器身份。另记部署历史、授权与快照。禁止明文后备和服务按用户给定路径读文件 |
| 系统能力 | 在 Rust 源码中未发现 Portproxy、SCM、Named Pipe、网卡互斥调度或只读 MCP 对应完整实现 | 独立平台适配器及可注入模拟实现。上游逻辑分组不能直接视为独占监听调度 |

## 三个参考项目的只读对照

- USB Power MCP（40975af）中 server.py:32–45 使用 IPv4Network，拒绝空列表及全 IPv4 网段，限制监听地址。101、111–112、157–165 检查可配置 Token、Host/Origin、DNS rebinding 和实际 TCP 对端。service.py:35 将配置及 Token 交给应用。config.example.json 有 listen、port、allow 等键。test_access.py 包含持久化、轮换、认证及权限用例，未在 Linux 运行 Windows 相关测试。
- 可借鉴多条来源 OR 匹配和拒绝用例。PortWeave 需补 IPv6 与映射地址、显式通配监听、LAN 强制 Bearer 与可信加密通道。默认关闭，启用默认回环。按每次请求的最新授权过滤，再做聚合。撤销时同步处理存续会话。五个只读查询见 §9.2，网卡列表一次返回获授权配置。禁用写工具，隐藏未授权计数、候选、第三方映射与差异细节。
- Camera Firmware Updater（27eb975）network.py:46、157、211 分开处理 WLAN 操作、状态和重连。同机验收让升级器独占热点操作，PortWeave 被动观察，升级端口默认不探测。
- FTDI GPIO MCP（c57599c）server.py:129–136 同时注册读写工具。可参考工具与服务生命周期分离，排除硬件写入和主动探测。未复制参考代码及设备配置。

## 需求交叉审查与实施顺序

1. **§5.1 第 144 行与 §5.2 第 149–152 行存在实现歧义。** 前者写明解密供 russh 使用，后者及 A30–31 强制真实执行随附或系统 ssh.exe。建议将前者理解为内存解密及签名约束，不增设用户可见的第三客户端。保留独立连接、凭证、主机指纹模型。此解释待确认，不能以 russh 通过代替 A30。若要求同时采用 russh，需明确它在签名链中的角色。
2. **优先验证无人登录。** 在隔离 Windows 测试机上，以专用身份加载配置文件，用户身份读原文件，经鉴权 IPC 导入，确认托管后使用账户范围 DPAPI 和预设 ACL。移动源文件、重启未登录，分别让两个受保护绝对路径的客户端通过服务私有 Agent 完成 L/R。记录进程路径、版本、服务身份、监听证据及指纹变化时的拒绝结果。客户端不兼容时明确报错，不静默替换、共享 Agent 或写明文。密码认证的非交互兼容性单列验证。安装迁移另查孤儿进程与旧路径。
3. **§4.1 重建与 §7.4 未知状态。** 只有成功回读且部署记录完整匹配才定向删除旧自有项。拟采用持久操作日志，变更前复核、变更后验证映射和监听。外部修改、来源不明或读失败时暂停破坏性操作，记录冲突或 unknown/stale。删除与新增之间崩溃需重放测试。运行期间单独呈现 configured、desired、observed，映射一致仍可能未监听。停止和卸载时的自有项保留策略仍待定。
4. **§3、§6、§7 联动。** 主机、范围、地址族、地址和 TCP 端口共同界定冲突，含通配重叠。仅本机负责的目标可校验本地路由。建议 SSH-L 校验到 SSH 服务器的连接，SSH-R 分开记录会话路径和本地目标路径；互斥适用边界待确认。未证实远端监听时报告 unknown。Portproxy 无强制出口，按真实前缀和系统实际选路判定，未知时不部署，绝不改路由。
5. **调度与监控。** 常规规则独立。默认关闭 Wi-Fi，只有策略开启且存在启用关联规则才被动读取。关闭时取消采集、撤销关联转发并保留绑定。事件加 1 秒快照；低数字优先、同优先级保持当前或按稳定顺序。恢复连续 3 秒才自动抢占，保持模式不抢占，锁定失效撤销且不切换。先证实旧入口释放再串行部署。探测超时、失败阈值和资源预算用实测确定。
6. **§8–9 统一视图。** 列表稳定保留排序、选中及滚动，编辑预览与实际拓扑分开。GUI、CLI 和 MCP 读取同一版本快照。区分监听地址和客户端可访问入口，不能推荐通配地址、未验证的远程监听或不可用通道。回读不触发网络探测。
7. **交付顺序。** P0.1 建立锁定工具链、敏感信息检查和 Linux/Windows CI。P1 先验证 SCM、IPC、OpenSSH 和 Portproxy，再接统一列表与基础拓扑。P2 网络感知，P3 调度与运行拓扑，P4 隔离只读 MCP，P5 迁移、长稳、安装和实机验收。原件第 12 节其余 SDK、schema、UI 和可选能力仍待设计。

## 上游构建复现

在四个关联仓库以外独立检出，核对 git rev-parse HEAD。Debian 13 x86_64，Node.js 24.22.3、pnpm 11.25.0、Rust 1.101.0。上游 CI 使用 Node 22，版本差异需保留。以下路径激活命令仅适用于本次云端用户目录。

```bash
source ~/.local/pw-sdk/env
git clone https://github.com/kalfian/tunnel-pilot.git
cd tunnel-pilot
git checkout --detach 461a74c4e23f56ca40dda2b988f4e12f884fcb6c
pnpm install --frozen-lockfile --ignore-scripts
pnpm check
pnpm test
pnpm build
cd src-tauri
cargo test --locked --no-default-features --features server --lib -j 6
```

完整服务端带 Web UI 需先在根目录执行 pnpm build:web，再在 src-tauri 执行 cargo build --locked --no-default-features --features server --bin tunnel-pilot-cli。build.rs 在缺失 dist-web 时会生成替代页面，编译成功不能证明 Web UI 已打包。桌面构建参考 .github/workflows/tauri-build.yml 的 pnpm tauri build --config src-tauri/tauri.ci-gate.conf.json。上述完整打包未执行，Windows 端也未实测。

### 本次结果

- Svelte 检查 0 错误、0 警告。Vitest 24 个文件、246 项全部通过，日志含 jsdom 导航未实现提示。Vite 生产构建成功。
- Rust server 特性库测试共 281 项，280 通过、0 失败、1 忽略。包括本地转发字节计数、断线重连和唤醒恢复。未据此认定 Windows 支持。
- 以上仅验证上游。配套 TEST-MATRIX.md 中 A01–A32 均为 PortWeave 验收任务，未执行。
- 忽略项为 test credentials::tests::real_keychain_roundtrip ... ignored, requires a live, unlocked OS keychain (run: cargo test -- --ignored)
