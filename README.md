# PortWeave

面向 Windows 网络转发与嵌入式设备调试。项目采用独立实现。当前处于工程准备期，尚无可部署的服务或安装包。

[需求 V1.0.4](PortWeave-Requirements.md) · [架构](docs/ARCHITECTURE.md) · [决策](docs/DECISIONS.md) · [上游审查](docs/UPSTREAM-AUDIT.md) · [进度](docs/PROGRESS.md) · [交接](docs/HANDOFF.md) · [测试矩阵](docs/TEST-MATRIX.md) · [实机任务](docs/LOCAL-TEST.md) · [已知问题](docs/KNOWN-ISSUES.md)

云端负责开发和模拟测试，Windows 独立验收。首次基线之后通过功能分支和 PR 交付。

## 核心开发

安装 rustup 和系统链接器（Windows 使用 MSVC C++ Build Tools 与 Windows SDK）。CI 固定 Rust 1.90.0。Linux 执行 `bash scripts/setup.sh`，Windows PowerShell 执行 `./scripts/setup.ps1`。脚本为当前工具链添加 rustfmt、Clippy，再按 Cargo.lock 构建和测试核心。当前不需要桌面依赖。

提交前执行 `cargo fmt --all -- --check` 和 `cargo clippy --workspace --all-targets --locked -- -D warnings`。CI 覆盖 Linux 和 Windows 核心库，尚不生成安装包。

## P1 服务原型

Windows 下 `cargo build --locked` 生成 target/debug/portweave.exe。SCM 入口为 `portweave.exe service`，注册后的管理员终端可运行 `portweave.exe status` 查询。状态帧中的 forwarding=unavailable 表示未配置启动映射。仅 CI 使用临时服务注册，切勿将开发目录的程序注册为生产服务。

## Portproxy 验证范围

服务启动时支持一条显式启用的 127.0.0.1 到 127.0.0.1 的 TCP 映射。默认无配置，不变更系统。状态命令返回启动结果，尚未实现持续监控。服务停止会保留映射，必须在卸载前显式停用并验证撤销。当前仅在一次性 Windows CI 中启用，详见 [验证记录](docs/LOCAL-TEST.md)。

## 多规则管理（开发中）

在已注册的隔离测试服务上，管理员通过本地管道使用以下命令。入口固定为 127.0.0.1，目标为 IPv4 地址和端口。以独立端口为键。不要与旧版单规则试验键混用。

```powershell
portweave set 8080 127.0.0.1:8000
portweave list
portweave disable 8080
portweave enable 8080
portweave disable 8080
# 等待 list 显示配置一致且不再监听后删除
portweave remove 8080
```

accepted 仅表示受理。list 从后台快照读配置、期望、映射、监听、采集时间和目标可达性。未探测的目标返回 unknown。status 中的 forwarding 字段仅对应旧启动试验键。

## SSH 管理（开发分支）

SSH 配置由 Windows 服务保存。当前支持 OpenSSH 格式的 Ed25519 私钥和 IPv4 监听。运行 `portweave key-import --allow-unattended PATH` 表示授权服务在无人登录时使用该密钥。仅在本地读取文件和询问口令。导入结果包含凭证 ID 与公钥指纹。服务端主机公钥必须从可信渠道单独核实。

以下均以 `portweave ssh` 为前缀，名称使用小写字母、数字、点、短横线或下划线。

| 命令 | 操作 |
|---|---|
| `client [system或bundled]` | 查询或显式切换，现有会话保持到下次连接 |
| `keys`、`alias ID NAME` | 查看凭证指纹和引用，设置别名 |
| `profile NAME HOST PORT USER ID KEYTYPE BASE64` | 将凭证和 SSH 主机公钥绑定到连接配置，KEYTYPE 和 BASE64 来自服务器公钥 |
| `profiles`、`profile-impact NAME` | 查看连接和依赖规则 |
| `test NAME`、`test-result TOKEN` | 后台测试一次 SSH 认证，凭返回的临时编号查询结果，不申请转发或运行远程命令 |
| `add RULE NAME L LISTEN TARGET` | 保存停用的本地转发，LISTEN 和 TARGET 均为 IP:端口，远程转发使用 R |
| `edit RULE NAME L LISTEN TARGET` | 编辑已停用 SSH 规则，保留规则 ID 和停用状态 |
| `list`、`start RULE`、`stop RULE` | 查看、启动和停止。非回环监听会向其他设备暴露端口 |
| `profile-rekey NAME OLD_ID NEW_ID` | 先查看影响范围并停止相关规则，再替换该配置的凭证 |
| `remove RULE`、`profile-remove NAME`、`key-remove ID` | 依次移除已停规则、无引用连接和无引用凭证 |

SSH 状态中的 signed 仅表示已完成签名。SSH-L 另查进程实际监听。SSH-R 未经远端独立确认时保持 unknown。

## Windows 桌面开发

在 desktop 目录用 Node 24 执行 `npm ci --ignore-scripts`、`npm run check`、`npm test`、`npm run build`。用 `npx playwright install chromium --only-shell` 和 `npm run e2e` 运行模拟服务的浏览器回归。Windows 安装 MSVC、WebView2 和 Rust 后运行 `cargo build --locked --manifest-path src-tauri/Cargo.toml`。当前控制管道要求本机管理员权限。SSH 管理支持切换客户端、原生托管导入、凭证引用和连接配置管理。仅将可信服务器公钥用于连接配置。

## 网卡关联

`portweave interfaces` 读取服务的网卡快照，名称、描述和 SSID 使用十六进制字节表示。接口标识为 32 位十六进制 GUID。`portweave wifi on` 允许按需读取 Wi-Fi 当前连接，`wifi off` 关闭此策略，默认关闭。不会主动扫描热点或修改路由。

`portweave associate PORT TARGET GUID,wired,-,same,-` 保存并启用关联规则。以实际接口类型选择 wired 或 wifi，第三项可填预期本机 IPv4 CIDR，第四项 routed 表示允许跨网段，最后一项可指定 Wi-Fi SSID 的十六进制字节。横线表示不限定。路由验证始终保留。`set` 保留已有绑定。停用后可用 `unbind PORT` 显式解除绑定。

## 互斥组

用 `portweave group PORT auto CANDIDATE ...` 新建或更新停用的 Windows 组。每个候选是单个带引号的参数，格式为 `ID;IPv4:PORT;GUID,wired,-,same,-;off`。最后一项 off 为关闭探测，显式选择 tcp 时仅定时尝试连接配置目标。固件升级端口请保持关闭。用 `enable PORT` 启动。

`portweave priority GUID NUMBER` 保存网卡调度优先级，默认 100，值小优先，不改变系统跃点。`portweave mode PORT auto` 自动切换，hold 保持当前有效候选，lock:ID 锁定指定候选。锁定失效会停止转发。切换可能中断已有 TCP 会话。

## 只读 MCP

[配置、访问授权、Codex 和 Cursor 客户端模板](docs/MCP.md)。默认关闭，回环也要求令牌，局域网要求 HTTPS。

## 管理和备份

在本机管理员终端使用 `portweave service status` 查看两个服务、账户和安装路径。将 status 替换为 start、stop 或 restart 可启动、停止或重启。停止会中断隧道，撤销可确认归属的转发，并保留启用状态。不可确认的映射保留供人工核对。请勿直接删除服务或安装目录。

- `portweave export REPORT.json` 默认导出脱敏规则摘要，不可还原。
- `portweave export --include-network BACKUP.json` 生成包含地址、SSID 限定、SSH 主机和用户名等信息的私有规则备份，文件必须不存在，应保存在受保护目录，禁止提交到公开仓库。
- `portweave import BACKUP.json` 仅恢复新规则。先在目标机器重新导入密钥并创建同名、同用户、同主机公钥指纹的 SSH 配置。关联规则必须重新核对本机网卡 GUID。恢复项一律停用，逐条审阅后启用。遇到运行时冲突会报告已写入数量，不覆盖已有规则。MCP 授权、访问令牌、私钥、口令及部署归属不随规则恢复。

Windows 的 PORT 可用端口号、指定的 IPv4:端口或 0.0.0.0:端口。仅端口号默认本机回环。通配地址会向所有接口开放监听范围，不能作为客户端连接地址。指定监听地址时 MCP 资源 ID 中将冒号写成 @，例如 tcp:192.0.2.1@8080。
