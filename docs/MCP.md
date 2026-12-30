# 只读 MCP

服务默认不监听。桌面「只读 MCP」中先生成一次性显示的令牌，保存到客户端秘密存储，然后启用本机监听或显式设置 HTTPS。逐项允许需要读取的规则、组、候选和网卡。服务关闭再开启时仍保留授权，请定期核对。轮换会立即使原令牌失效。调试入口单独配置，业务端口不受 MCP 白名单保护。

## 本机管理命令

下表命令均以 `portweave mcp` 开头。

| 命令 | 作用 |
| --- | --- |
| `status` | 查询监听、错误、授权和令牌是否存在，不返回令牌 |
| `rotate` | 生成并仅返回一次新令牌。不要重定向到日志或共享终端 |
| `local 127.0.0.1:9741` | 本机访问，默认仅接受本机地址 |
| `lan 192.0.2.10:9741 tools.example CERT_SHA256 192.0.2.32/28 192.0.2.90` | HTTPS，指定服务器名、证书和来源，允许多条 IPv4/IPv6 或 CIDR |
| `grant tcp:8080` / `revoke tcp:8080` | 允许或撤销规则，可用同样方式设置 ssh:规则ID、group:入口端口、candidate:入口端口:候选ID、nic:接口GUID |
| `endpoint tcp:8080 device.example 8080 http` | 设置访问主机、端口、协议 |
| `endpoint-remove tcp:8080` | 移除调试入口 |
| `off` | 停止 MCP，保持现有业务转发 |

局域网模式仅使用 Windows 本地计算机个人证书库（LocalMachine/My），证书须包含服务器认证用途和匹配 DNS 名称或 IP 的 SAN。服务身份须可使用私钥。CERT_SHA256 为证书 DER 的 SHA-256 指纹，64 位十六进制。客户端须验证信任链和名称，不要禁用验证。通配监听会暴露所有网卡，请优先绑定管理地址。防火墙不自动放行。如需配置入站策略，仅为程序和需要的来源及端口开通。禁止将普通反向代理请求头作为源地址依据。

## Codex 模板

在客户端本机的 config.toml 添加以下节。将 PORTWEAVE_MCP_TOKEN 通过该客户端的安全环境配置提供，不写入仓库。远程场景把 URL 改为证书对应的 HTTPS 地址。

```toml
[mcp_servers.portweave]
url = "http://127.0.0.1:9741/mcp"
bearer_token_env_var = "PORTWEAVE_MCP_TOKEN"
```

## Cursor 模板

写入本机的 MCP 客户端配置，使用支持环境变量插值的 Cursor 版本。

```json
{
  "mcpServers": {
    "portweave": {
      "url": "http://127.0.0.1:9741/mcp",
      "headers": {"Authorization": "Bearer ${env:PORTWEAVE_MCP_TOKEN}"}
    }
  }
}
```

## 连接检查

客户端连接后执行 tools/list，应只发现下列五个工具。先调用 get_service_status，再用 list_tunnels 和 list_network_interfaces 观察授权范围。默认列表为空。有授权时核对 get_tunnel_status 与 get_debug_endpoints。撤销授权后重复查询，详情应返回资源不可用。HTTP 401 表示令牌不匹配，403 检查 Host、Origin 及监听模式。来源不在白名单时服务可直接关闭连接。

本实现接受无会话的 Streamable HTTP POST，返回 JSON，不支持订阅或长连接。URL 的 Host 必须与配置一致。网络请求不触发设备探测。不同服务、客户端和系统证书环境仍需兼容性实测。

## 只读技能模板

先读取服务状态和授权调试入口。仅当配置核对一致、实际监听已确认且用户配置了可用的访问地址时列为候选入口。单独说明目标探测与客户端可达性。不要猜测未配置的主机，不从目标 IP 反推入口，不将通配或远端回环地址作为自身目标。不要尝试变更转发、网卡或凭证。连接外部设备或升级固件前另行核对用户授权。
