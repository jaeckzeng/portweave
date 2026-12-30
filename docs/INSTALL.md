# PortWeave · Windows x64 测试包

适用于隔离测试机。需要 64 位 Windows、WebView2 Runtime、IP Helper 和管理员安装权限。安装包内置 OpenSSH 客户端，无须启动 sshd。不要在固件升级期间安装、修复或切换通道。

## 首次安装

从项目 GitHub Actions 成功的 push 构建下载 PortWeave-Windows-x64 压缩包。核对提交号与 manifest.json 中的 revision，解压到受信任的独立目录。当前包未做发布者签名，清单只能检查文件一致性。请使用可信来源，遵循组织的脚本执行策略。

在解压目录用 64 位管理员 PowerShell 执行以下命令。默认仅系统和提升权限的管理员可以控制规则。

```powershell
.\Setup.ps1
& "$env:ProgramFiles\PortWeave\portweave.exe" service status
& "$env:ProgramFiles\PortWeave\portweave-desktop.exe"
```

若希望免提升使用桌面，在安装时选用 `.\Setup.ps1 -Control CurrentUser`。这会授权执行安装的 Windows 账户，包括该账户的所有本机进程，控制转发、使用已托管的 SSH 身份、管理 MCP 和令牌。只适用于可信的个人测试账户。安装后在普通权限下启动桌面并导入私钥，文件由运行桌面的用户读取。服务启停仍须管理员权限。使用 `.\Setup.ps1 -Action Repair -Control AdminsOnly` 撤回授权，操作将重启服务。

## 验证与排查

1. 在服务面板核实两个服务均运行，主服务身份为 NT SERVICE\PortWeave。Windows 服务已关联此安装目录。请勿直接移动、重命名或删除该目录。更换位置请通过安装程序迁移或重新注册服务。当前版本仅支持 Program Files 下的固定目录。
2. 先使用回环地址和已知测试服务建一条 Windows 规则。检查配置一致、监听就绪和实际数据往返。目标未探测时保持未知。通配入口可能向其他网络开放，请核实防火墙策略。
3. 测试 SSH 时核实服务器公钥。导入私钥时选“是”授权长期托管，选“否”仅解锁到服务停止，选“取消”退出。临时解锁在退出桌面后仍有效。重启服务后重新导入相同密钥并选“否”恢复临时身份。
4. 桌面退出不会停止服务。请用管理员终端的 `portweave.exe service restart` 顺序重启两个服务。正常停止时撤销有归属证据的映射。崩溃时映射可能保留，SCM 尝试恢复，路由服务重启时重新核对、撤销、部署。外部修改或归属不明时停止覆盖，人工核对。用 `list`、`ssh list` 和 `events` 查看本机状态，公开反馈前去除网络地址和标识。
5. MCP 默认关闭。启用前阅读随包 MCP.md。不要发布令牌、私有备份、原始日志或设备信息。

## 升级、修复、卸载

先关闭桌面，保存私有配置备份并确认允许中断连接。在可信的新包目录运行 `.\Setup.ps1` 原位升级。保留服务身份、授权和数据，升级失败尝试回退。缺少程序文件时使用 `.\Setup.ps1 -Action Repair`，受损的旧目录保留供检查，请勿运行其中的程序。服务归属不明时中止。

在原安装包目录运行 `.\Setup.ps1 -Action Uninstall`。需两个服务可用。若无法确认已撤销自有映射则保留服务和归属记录。卸载保留本机配置及受保护的密钥库，重装可能恢复既有授权和规则。停用 MCP、移除授权、停用并删除测试规则和连接、删除无引用的测试凭证后再卸载。
