# LegacyTail

面向越狱 iOS 6（iPhone 4 / 4S，ARMv7）的原生 Tailscale 兼容客户端，使用 C、WireGuard 与 Darwin utun，不依赖 Go 或 NetworkExtension。非 Tailscale 官方项目。

**[UIKit 图形客户端 0.6.1 alpha](gui/README.md)** 依赖 [0.6.0 服务包](https://github.com/scaraOvO/LegacyTail/releases/tag/v0.6.0)。先安装服务，再用 root 执行 `dpkg -i LegacyTail-GUI-0.6.1-alpha.deb`，切换到 mobile 运行 `uicache` 后重启桌面。也可单独选择支持临时签名的越狱 IPA 安装器，沙盒可能阻止访问服务。两种 GUI 包不要同时安装。首次注册和自启见 Setup，尚未真机验证。

[下载](https://github.com/scaraOvO/LegacyTail/releases) · [构建说明](BUILD.md) · [英文详细文档](README.md)

## 版本

- **0.5.2**：已在真实 iPhone 4S 验证官方登录、Tailnet IP、DERP + WireGuard、系统 utun、多节点 IPv4、双向网络通信、官方 Tailscale ping；SSH 已到主机密钥确认环节。
- **0.6.0 alpha**：新增 UDP P2P/STUN 打洞及 DERP 回退、常驻后台服务、状态管理、IPv6、MagicDNS、IPv4 子网与实验性 IPv4 Exit Node。已交叉编译和执行主机测试，但新增功能未进行 iOS 6 真机验收。此版本仅含命令行与服务。

## 安装

root shell 执行：

```sh
dpkg -i LegacyTail_0.6.0_iphoneos-arm.deb
legacytail register /var/root/legacytail.keys
legacytail up /var/root/legacytail.keys
```

用现代浏览器打开授权链接，再使用同一个身份文件注册。如已使用旧测试身份，可执行 `legacytailctl migrate-test-identity` 安全迁移（保留原文件）。私钥不要外传。Ctrl+C 停止前台隧道。

后台服务（先停止前台隧道）：

```sh
legacytailctl start
legacytailctl status
legacytailctl peers
legacytailctl stop
legacytailctl autostart-on
legacytailctl autostart-off
```

默认不会开机连接；手动开机自启仅 root 可设置。详情见 [SERVICE.md](SERVICE.md)。

## 实验功能

```sh
legacytail up /var/root/legacytail.keys --derp-only
legacytail up /var/root/legacytail.keys --ipv6 --magic-dns
legacytail up /var/root/legacytail.keys --accept-routes
legacytail resolve <启动时输出的端口> <完整域名> A
```

- IPv6 仅 Tailnet 节点 /128，不包含 IPv6 子网和出口。
- MagicDNS 只有认证地图支持时才可用；可选系统局部 DNS 发布未在 iOS 6 实测，不改变全局 DNS。
- 子网路由仅接受控制面批准的非重叠 IPv4 路由。
- Exit Node 是实验性 IPv4 实现，要求单独显式开启 `LEGACYTAIL_EXPERIMENTAL_EXIT=1` 以及 `--exit-node <出口节点的Tailnet IPv4>`，仅适合可恢复的独立测试设备；当检测到物理全局 IPv6 或无法保护中继/控制连接时拒绝启动。无 kill switch，不保证所有流量/DNS 都通过出口。不要用于隐私保护或远程管理中的设备。扩展模式当前仅前台可用。

默认保留 TLS 验证。自签 DERP 请使用可信 CA 或指纹；仅认证地图明确标为 InsecureForTests 的中继可以显式开启测试开关，详见英文 README。

项目未审计，不能替代现代官方客户端，也不支持 Tailnet Lock 或完整访问控制扩展。不要承载敏感业务。
