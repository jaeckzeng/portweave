main 首次文档基线。用 git rev-list --max-parents=0 HEAD 定位。下一分支 chore/p0-1-bootstrap，建立独立 Rust 核心与 CI。

P0.1 分支 chore/p0-1-bootstrap，基线 c331bd7。受测核心 SHA 用 git log -1 --format=%H -- crates/core 定位。Linux Rust 1.101.0 下 bash scripts/setup.sh 与 pwsh -File scripts/setup.ps1 均通过，Clippy 和格式检查通过。CI 固定 1.90.0。尚未实现客户端路径验证、Agent、实际转发和安装器。下一步见 LOCAL-TEST.md，先在 P1 功能分支构建可测试服务。
