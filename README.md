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
