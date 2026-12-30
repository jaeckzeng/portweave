P0 静态审查及上游测试完成。PortWeave A01–A32 均未执行。下一步为 P0.1。
P0.1 核心已编码、Linux 编译通过，3 项单测通过。Windows CI 结果查 Actions，实机未验收。下一步验证 P1 服务身份、IPC 和私有 Agent。

P0.1 经 PR #1 合并。P1 第一批已编码。Windows 托管 Runner 已通过服务启停、重启和状态查询，Linux 通过 10 项核心测试。Portproxy 只实现重建算法与模拟后端，尚无系统写入。A01–A32 仍待实机验证。
P1 回环原型已接入 Windows Portproxy。7d71d97 在托管 Windows 通过实际字节传输、服务重建、停用和未决保护。未完成完整 A01/A02。
P1 多规则原型 fc167d0 已通过 Linux/Windows CI，含 Windows CLI 创建、重启、独立启停和删除。下一项为 SSH 双客户端兼容性及凭证托管。
P1 SSH 参数生成支持 L/R，Linux 12 项测试通过。两个客户端均连接了私有管道，初次探针未识别首帧，正在验证 session-bind。
22c29c3 已验证两个 Windows 客户端均先发送 session-bind 再请求身份列表。新增账户范围 DPAPI 适配器及引用绑定、错误输入测试。
P1 c83e10d 在 Windows CI 通过账户密钥库与加密 Ed25519 跨服务重启指纹校验。签名协议核心新增会话绑定和拒绝用例。
292ae48 Windows CI 已通过两个客户端的受限 Agent 认证和 L/R 数据往返。服务重启凭证测试和数据通道测试目前独立。
P1 f3f6172 托管密钥经 SCM 实际 SSH-L 传输、断线重连、客户端切换及服务重启验证成功。新增凭证别名、依赖检查、按配置替换及删除。
P1 c606ad0 的 [双平台及桌面构建](https://github.com/jaeckzeng/portweave/actions/runs/52753322132) 通过。统一列表、预览、SSH 配置及原生私钥导入已编码。新增浏览器模拟两项通过，Windows 原生交互尚待实测。
P1 新增 SSH 连接测试及无转发参数单测。Windows CI 用独立认证后断开的回环会话验证。
P1 df780b2 Windows CI 通过独立 SSH 认证、重连和系统与随附客户端数据回环，末尾删除检测因服务自检标记误列为凭证失败。修正枚举并增加停用规则编辑及跨后端冲突保护。
9eda153 已通过 Windows SCM 测试，含凭证删除检查和跨后端入口保护。P2 纯网络判断和 Windows IP Helper 及被动 WLAN 适配器已编码。
193d4f2 已通过 Windows 原生接口枚举和回环路由测试。新增关联配置、刷新、启停撤销及 CI 回环 CIDR 错配和恢复场景。
e8838b0 的 Windows 服务测试验证真实 CIDR 失配撤销、重启和恢复。桌面网卡详情、绑定、策略及阻止原因已接入。
P3 调度核心、Windows 组管理、独立网卡优先级、TCP 探测与 CLI 已编码。新增锁定失效后撤销、重启保持、解除后恢复集成测试。
360cfbc Windows CI 已验证组锁定撤销、重启保持、解除锁定及恢复。桌面新建与编辑、组展开、分支拓扑、优先级与模式切换已编码。
4bef26a 已通过 P3 双平台及桌面 CI。P4 完成只读 MCP 核心、Windows SChannel 适配与服务管理命令。Linux 28 项、MSVC Clippy 通过，HTTP/TLS 回环脚本已添加。
7a20263 Windows CI 已验证真实 MCP HTTP、资源撤销、轮换和 SChannel TLS。新增桌面授权、入口、令牌一次性显示与 docs/MCP.md。
P5 虚拟服务账户、Portproxy 分权服务、受控安装脚本与 CI 安装修复卸载场景已编码。
新增本机服务管理、实际路径与账户显示、停止撤销和重启验证。桌面 5 项浏览器通过，Windows 构建切换到 release 模式。
P5 e6584a5 的安装、分权转发、修复、DPAPI 解密及卸载已通过 Windows CI。新增凭证隔离的规则备份及恢复，核心 29 项通过。
新增 IPv4 指定接口与通配监听、交叉冲突检查、运行差异核对和入口暴露提示。核心 30 项，桌面 5 项通过。
206005c 已通过 Windows release 安装、SCM 重启、修复与卸载。新增服务每秒共享采样和本机最近 120 条状态变化，桌面检查通过。
7f2efd6 Windows 安装版已通过备份恢复、实际 SSH 隧道和虚拟服务账户重启解密。临时解锁与 GUI 状态已编码，新增 CI 检查锁定与删除。MSVC Clippy、前端 4 项单测和构建通过。
临时凭证版本桌面 5 项浏览器测试通过。新增明确授权当前用户、升级保留授权、管理员撤销和缺失程序修复场景。Windows 包内加入 INSTALL.md。
9f0bd58 Windows 服务测试通过临时凭证重启锁定、拒绝解密与删除。新增批量系统回读、独立 TCP 目标探测及备份兼容。Linux 核心 31 项、桌面 4 项单测及 5 项浏览器测试通过，MSVC Clippy 通过。
