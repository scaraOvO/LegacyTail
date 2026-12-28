# LegacyTail

面向越狱 iOS 6 的 ARMv7 原生 Tailscale 兼容客户端实验。已在真实 iPhone 4S 验证官方登录、官方 Tailnet 地址分配、DERP + WireGuard、utun 网络接口、多节点 IPv4、双向网络通信以及官方 DISCO ping 响应。

当前 0.5.2 通过 DERP 转发；只适用于测试网络，尚未审计，不建议生产环境承载敏感业务。尚未实现直连打洞、完整 ACL / Tailnet Lock、常驻管理、GUI、MagicDNS、IPv6 数据面、子网路由和 Exit Node。

安装包见 Releases。root shell 执行：
```sh
dpkg -i LegacyTail_0.5.2_iphoneos-arm.deb
legacytail register /var/root/legacytail.keys
legacytail up /var/root/legacytail.keys
```
在现代浏览器通过登录 URL 授权测试节点。身份文件只保存在设备上，不要分享。Ctrl+C 停止。自签中继建议配置可信 CA 或 CertName 指纹，测试模式参见英文 README。试验过程中默认路由和 DNS 不变。

开发计划：P2P 直连、后台服务、iOS 6 原生界面、DNS/IPv6 与扩展路由。构建说明见 BUILD.md。
