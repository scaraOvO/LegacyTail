# LegacyTail 0.6.6 alpha · iOS 6 ARMv7

Use **LegacyTail-Full-0.6.6-alpha.deb** in a jailbreak package installer such as iFile. Remove any separately installed GUI first. Tap Install, then respring if needed. This single package upgrades the service and includes the UIKit app, network client, controller and confirmation helper. An IPA alone lacks the required root service.

打开 LegacyTail，点左上角「设置」中的「登录 Tailscale」，确认系统提示。在可信设备的浏览器打开弹窗中的私人链接，授权后点「已批准」，打开「连接」。已有身份可以直接尝试连接。开机自动连接需要另行点按系统确认。请勿分享授权链接。若未见系统弹窗或提示失败，设置不会更改。

Only the fixed root helper handles login output. It accepts a short official login.tailscale.com/a/ URL and displays it in a system alert for manual entry elsewhere. Do not approve unsolicited prompts. Other mobile processes can request a prompt. System alerts rely on private iOS APIs and have not been verified on physical iOS 6. The app uses the original root-owned socket and never runs a shell.

For developers, set TOOLCHAIN and SDK as in BUILD.md. Build the current networking binary with `./build-ios.sh` first. Run `gui/full.sh /path/to/LegacyTail_0.6.0_iphoneos-arm.deb` with the pinned original release package, then `python3 gui/verify.py` and `tests/approval.sh`. The latter simulates helper results. SpringBoard installation, alerts, authentication, Unix socket access and tunnel operation need physical verification.

在左上角「设置」点「实时日志」查看最近 80 条事件，支持暂停和继续。断开连接，在「设置」修改 DERP TLS 强制验证并确认系统弹窗。关闭只允许受信控制端标记的测试中继使用例外，重启后有效。默认保持开启。

连接后，首页按控制端提供的所有者显示设备。点击设备可查看主机名、IP 和在线状态，再点 Tailscale Ping 进行一次加密 DISCO 探测。节点未提供状态时显示未知。只列出当前网络映射中的 Tailnet IPv4 设备，最多 256 条。没有已安装路由或 DISCO 密钥的节点无法发起探测。
