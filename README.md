# appleservices — iCloud 登录与 Windows 验证码

> [!WARNING]
> 本项目是非官方、仅限非商业用途的源码公开项目，与 Apple Inc. 无关联或授权关系。
> 使用者必须仅操作自己拥有或获明确授权的账号与设备，并自行承担账号风控、锁定、
> 会话失效、数据丢失、订阅或费用变化等风险。严禁商用；下载、运行或分发即表示接受
> [许可证](LICENSE)和[免责声明](DISCLAIMER.md)。权利投诉见[下架政策](TAKEDOWN.md)。

这个版本提供设备身份认证、Apple ID 登录、双重验证和 iCloud 登录令牌获取。
普通登录成功获取 `mmeAuthToken` 后结束，不恢复钥匙串，不读取密码、照片或联系人。
可选的 Windows 验证码入口会登记设备、查询设备状态和监听 AuthKit 登录请求。

`cmd/login` 不执行账号设备注册或 Apple 验证码推送接收。登录成功指 Apple 接受认证并返回 iCloud 令牌，
不保证本程序出现在 Apple 账号设备列表，也不表示它成为能接收后续 2FA 的受信任设备。
`state/device.json` 保存稳定认证身份。普通登录的验证码需手动输入；
Windows 本机验证码入口见下文。

iCloud+ 开通与礼品卡付款准备见 [开通流程](docs/icloud-purchase.md)：官方客户端兑换 → 面板预检查 → 确认订阅 → 核验付费容量。

新增[礼品卡协议兑换](docs/gift-card-protocol.md)：无需打开 Apple Music；会话准备已实测，新的礼品卡实际入账仍待验收。

## Windows 运行

需要 Go 1.26 或更新版本（已有 `bin/login.exe` 时可直接运行）。

```powershell
.\run-login.ps1
```

脚本会提示输入 Apple ID 和密码，密码输入不回显。首次登录可能需要验证码。
等待验证码时可输入 `resend` 重发当前方式，输入 `sms` 改为短信，输入 `device` 改为受信任设备验证码。
默认向受信任设备请求验证码，也可以选短信：

```powershell
.\run-login.ps1 -TwoFactor sms
```

使用自己的 anisette 服务：

```powershell
.\run-login.ps1 -Anisette 'https://your-anisette-server.example'
```

程序默认使用公共 anisette 服务池。设备标识及 provisioning 数据会发送给选用的 anisette 服务；
账号密码和验证码由本程序直接提交 Apple 的登录接口。

### 构建 Store 认证组件

面板的 iCloud+ 购买预检查需要 `bin/storeauth.exe`。在项目目录运行：

```powershell
.\tools\storeauth\build.ps1
# 可选：提前下载认证运行时资源，不登录账号或提交购买
.\tools\storeauth\build.ps1 -Prepare
```

脚本从独立的 `tools/storeauth` 模块构建组件，默认加载
`D:\appleservices-deps\environment.ps1`，可用 `-EnvironmentFile` 指定其他环境文件。
Go 依赖和工具链缓存沿用该文件配置；运行时资源使用 `APPLESERVICES_CACHE_DIR`，
未设置时缓存到 `D:\appleservices-deps\runtime-cache`，与一键启动面板一致。
脚本退出时恢复原工作目录和环境变量。更新认证组件后重新构建，再运行 `run-ui.ps1`。

### 家庭共享组件

面板的家庭状态查询、成员管理和共享储存操作依赖 `bin/familyinspect.exe`。
一键启动 `run-ui.ps1` 会在组件缺失时自动构建，已运行的面板无需重启。
更新家庭工具源码后可手动重建：

```powershell
.\tools\familyinspect\build.ps1
```

构建沿用 `D:\appleservices-deps\environment.ps1` 中的依赖和缓存配置，
不登录账号或更改家庭成员；二进制不提交到仓库。

## 命令行

```powershell
go build -o .\bin\login.exe ./cmd/login
.\bin\login.exe -help
```

可用参数：

| 参数 | 用途 |
| --- | --- |
| `-appleid` | Apple ID，也可用 `APPLESERVICES_APPLEID` |
| `-password` | 账号密码，推荐通过脚本隐藏输入或 `APPLESERVICES_PASSWORD` 提供 |
| `-dir` | 状态目录，默认 `./state`，也可用 `APPLESERVICES_DIR` |
| `-twofactor` | `trusted-device`、`sms` 或 `circle` |
| `-anisette` | 自定义 anisette 服务地址 |
| `-logout` | 删除本地会话，不会撤销 Apple 服务器上的会话 |

成功时只输出：

```text
iCloud authentication successful. Session cookies saved.
This command does not register a trusted device or receive verification codes.
```

失败返回非零退出码。程序不打印密码、令牌、Cookie 或账号内部编号。

## 库调用

```go
login, err := appleservices.BeginLogin(
    appleservices.Credentials{AppleID: appleID, Password: password},
    store, // 实现 appleservices.Store；文件实现见 cmd/login/filestore.go
)
if err != nil {
    return err
}
if login.NeedsTwoFactor() {
    if err := login.RequestCode(appleservices.TrustedDevice); err != nil {
        return err
    }
    if err := login.SubmitCode(appleservices.TrustedDevice, code); err != nil {
        return err
    }
}
client, err := login.Client() // 完成 iCloud 认证，保存会话 Cookie
if err != nil {
    return err
}
// client.DSID、client.ADSID、client.MMEAuthToken、client.CloudKitToken
// 是敏感的登录结果，按需在内存使用，不要打印到日志。
_ = client
```

`BeginLogin` 每次都会向 Apple 验证账号密码，缓存会话仅用于复用可信 Cookie、减少验证码提示。
必须成功调用 `Client()` 才算完成 iCloud 登录。
账号不匹配或缺少账号绑定信息的旧会话会被忽略；失效会话可能重新触发双重验证。

## 保存的状态

- `state/device.json`：稳定设备标识和 anisette provisioning 数据。
- `state/session.json`：账号绑定信息和可信 Cookie，不保存账号密码、验证码、设备锁屏密码或 iCloud 令牌。

状态目录含敏感认证数据，请保存在当前用户可访问的目录，不要上传到 Git。
默认的 `state/` 已加入 `.gitignore`；使用自定义目录时自行排除。

后台启动、续期与推送重连的关键日志带 UTC 时间。传输错误只记录
`timeout`、`dns`、`tls`、`eof` 等固定类别，不记录请求 URL 或原始网络错误。
`runtime.json` 的 `build` 保存后台构建版本；面板 `/api/view` 的 `build` 与
`status.build` 分别标识面板和所选后台。旧后台未上报版本时不推断其版本。

## 登录流程与修复

1. 获取 anisette 设备认证头。
2. GrandSlam / SRP 账号认证。
3. 如果需要，提交受信任设备或短信验证码，然后重新认证。
4. 从认证结果提取 PET，调用 iCloud `loginDelegates` 获取登录令牌。
5. 保存可信 Cookie 并结束。

已移除 `cloudkit`、`ckks`、`escrow`、`octagon`、`keychain` 以及原密码导出命令。
修复缓存存在时提前跳过认证、无需验证码时不保存会话的问题；会话现在绑定账号。
同时保留 anisette 服务提供的 User-Agent，并在刷新认证头失败时返回错误，避免使用过期数据。

2026-10-05 又对照上游进行了协议核查：补上 9 月旧 Xcode 客户端标识的兼容处理，
区分 HTTP 拒绝与 Apple 认证错误，兼容短信 JSON/HTML 返回格式，校验验证码响应中的 plist 错误。
`s2k`、`s2k_fo` 的计算已通过独立 Python SRP 实现生成的参考向量验证。
来源、无凭据探测结果及验证边界见 [协议核查记录](docs/protocol-audit.md)。

Apple 请求的证书验证传输现在遵循 `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY` 配置。
原来的传输会绕过环境代理，可能在设备初始化之前就出现连接被拒绝。

GSA 认证请求现在各用一条独立 HTTP/1 连接，避免复用连接导致 `init` 成功、
`complete` 返回 429。Cookie、设备身份、代理和证书验证保持连续。
实际验证已通过原账号的密码认证和服务端证明校验，进入双重验证码阶段；
随后完成短信验证、iCloud 登录令牌交换及会话保存。完整记录见协议核查记录。

短信验证码使用 GSA `/auth/verify/phone` 接口；支持自动发送短信的 201 返回。
验证码校验响应中的 PET 和服务令牌会保留在内存中，直接用于完成登录，避免丢弃令牌后再次触发双重验证。

## 验证与限制

```powershell
go test ./...
go vet ./...
```

Windows 竞态检测使用 `tools/test-race.ps1`，需要带 MinGW-w64 8+ 运行库的
64 位 GCC（旧 Dev-C++ GCC 4.9.2 不满足要求）。脚本检查 `libsynchronization.a`，
启用 cgo，并限制构建并发；退出后恢复环境变量和工作目录。

```powershell
.\tools\test-race.ps1 -Compiler 'D:\appleservices-deps\race-toolchain\gcc-16.2.0-mingw14\mingw64\bin\gcc.exe'
# 可选：用已缓存的官方 DLL 验证原生补丁与实际模拟执行，不下载资源或登录账号
.\tools\test-race.ps1 -Compiler 'D:\path\to\gcc.exe' -Packages './internal/sap/unicorn' -UnicornLibrary 'D:\path\to\libunicorn.dll'
```

也可通过 `APPLESERVICES_RACE_CC` 指定编译器。兼容运行库要求见
[Go 官方文档](https://go.dev/doc/articles/race_detector#Requirements)，便携 GCC 可从
[WinLibs](https://winlibs.com/) 获取；工具链应放在仓库外。

测试使用本地模拟认证和本地 HTTP 服务，不访问真实 Apple 账号。
本次已使用用户授权账号完成真实短信验证和 iCloud 登录，并使用保存的会话再次通过密码认证及 iCloud 令牌交换，未再次要求验证码。
未验证其他账号。随后已通过本机 Apple 推送服务取得真实令牌，设备登记请求被接受，
并实际收到新登录的 AuthKit 请求。随后接入 Windows 本机 ADI 模块，
本机生成码被另一个需要双重验证的新会话接受，该会话也完成了 iCloud 令牌交换。
验收没有使用测试期间发到 iPhone 的验证码。
这是非官方私有协议实现。

## Windows 本机验证码

### 可视化控制台

```powershell
.\run-ui.ps1
```

启动本机网页面板并打开浏览器，地址为 `http://127.0.0.1:18741`。
界面支持登录、首次短信验证、在线与推送状态、设备列表刷新、手动续登录、
显示/复制六位码和允许/拒绝当前登录请求。关闭浏览器不会停止后台，
点击“停止后台”才清理连接；设备身份与 Cookie 会保留。

面板沿用 `state/`。已支持控制接口的后台会直接接入；旧版后台需要用同一账号重新连接一次。
选择记住密码时，Windows 会用当前用户的 DPAPI 加密保存密码。未选择时，定时续期也会优先复用当前会话。
验证码仅通过本机响应显示，60 秒后隐藏；隐藏时间不代表 Apple 的验证码有效期。
面板及后台控制仅监听回环地址，校验主机、来源和随机控制凭据，页面不加载外部脚本或字体。

添加账号后，iCloud 激活和邮箱设置仍会自动执行。美区 iTunes 仅在点击“开通美区 iTunes”后开通，旧版待执行任务不会自动补跑。
网络中断后，每个续期周期最多定时复查三次。推送恢复可提前复查一次，两种复查都只检查已有会话。
查询容量或套餐不会重新申请 iCloud 授权。仅默认容量地址返回 401 时，不会提交账号密码。
如果设备列表返回 401 但 iCloud 仍可用，后台会保留会话，在下次正常续期时复核。
正常续期确认会话过期后仍可自动重新登录。收到 Apple 账户限制时，后台停止该账号的活动并保留本地记录。

首次运行脚本会编译面板与后台，需要 Go 和前述 Windows 本机依赖。
可使用 `-NoOpen` 不自动打开浏览器，或使用 `-Port` 更改端口。

本机已验证的入口：

```powershell
.\setup-native-adi.ps1
.\run-trusted-device.ps1 -Check
.\run-trusted-device.ps1
```

需要已安装的 iCloud for Windows、Go、64 位 Python 3.10+、gcc/MinGW，以及经过签名和哈希校验的
OpenBubbles 1.18.800.0 Windows 模块。此机器已有对应 Store 包缓存，脚本不自动下载或安装软件。
沿用已有 `state/device.json`；其他机器先用普通登录入口建立状态。
账号密码由脚本提示输入；首次验证默认向绑定手机号发短信。

登录后输入 `code` 可主动显示本机生成的六位码；收到登录请求时可输入 `allow` 或 `deny`。
发送一次测试登录请求可能也会通知账号原有的 iPhone。这个通知与首次短信验证是两个不同的步骤。

本机生成码的真实登录验收已通过。用户随后提供的 Apple 官网截图明确显示
`appleservices` 为可接收验证码的受信任设备。Circle 配对流程已接入面板和后台协议；真实 Apple 端到端配对仍需另一个已授权设备实际返回消息。此前使用手动 `code` 完成的验证不能替代这项验收。依赖和精确验证边界见 [实现记录](docs/trusted-device.md)。

保持登录及推送在线：

```powershell
.\run-trusted-device.ps1 -Background
.\run-trusted-device.ps1 -Status
# 主动停止时：
.\run-trusted-device.ps1 -Stop
```

后台每 10 分钟重新认证、续报设备并拉取设备列表，保存刷新的 Cookie。
首次短信验证需在前台完成。后台无自动退出时长，关闭终端输入仍继续运行，
不会自动批准请求或把生成码写入日志。Windows 注销/重启后需重新启动。
在线状态记录在 `state/runtime.json`，不包含账号、密码、Cookie 或令牌。
前台输入 `devices` 可重新查询设备数量与当前安装是否可见。

本项目使用自己的登录状态文件；Windows 官方 iCloud 客户端使用它自己的认证状态。
保持本项目在线不等于完成官方客户端的“验证你的 Apple 账户”。

### iCloud+ 储存页面报错

如果官方 iCloud for Windows 的储存空间页面显示 HTTP 400，先运行：

```powershell
.\tools\diagnose-icloudplus.ps1
```

该命令仅输出官方日志的时间、错误类别和返回码，不输出原始日志、账号、URL 参数或认证头。默认查看最近 24 小时；使用 `-Json` 可取得结构化结果。

`terms_update_required` 表示 Apple 要求更新服务条款，需要先完成官方客户端的条款流程。HTTP 401、账户验证提示和购买页面脚本错误分别记录；这些历史日志不能单独证明购买页面 HTTP 400 的原因，也不能证明账户目前已验证。排查记录见 [官方客户端验证记录](docs/official-icloud-verification.md)。

如果需要测试已安装的新 WebView2 运行时，可运行 `.\tools\start-icloud-modern.ps1 -Restart`。该入口只重启官方 iCloud 主界面，使用 Microsoft 签名校验通过的已安装运行时与单独页面缓存；环境变量仅作用于本次启动。正常重启官方客户端即可恢复原运行时与原页面缓存。这是兼容性测试入口，不代表账户验证或订阅错误已经修复。

原始源码保存在 Git 的初始提交 `d6fb108`，也有 `backups/original-source.zip` 备份。

## 许可与使用边界

本仓库从当前版本起采用 [PolyForm Noncommercial License 1.0.0](LICENSE)，属于源码公开
（source-available），不是 OSI 定义的开源软件。允许个人学习、研究、实验以及许可证列明的
非商业组织用途；不允许以盈利、收费服务、商业产品、商业内部应用或其他预期商业利益为目的使用。
需要商业使用时，必须事先取得相关权利人的单独书面授权。

仓库包含此前在 MIT 许可下发布的原始代码和其他独立许可组件；既有授权不能被追溯撤销，
这些部分继续遵循其原许可证。具体范围与版权通知见[第三方通知](THIRD_PARTY_NOTICES.md)。

本项目与 Apple Inc. 没有隶属、合作、授权、认可或担保关系。软件按“现状”提供，不保证可用、
安全、准确或持续兼容。使用者须仅操作自己拥有或获明确授权的账号、设备和数据，并自行遵守法律与
Apple 服务条款；在适用法律允许的最大范围内，作者、维护者和贡献者不承担使用或无法使用本项目
造成的损失。项目方没有维护、支持或继续公开的义务，可随时限制访问、归档或删除仓库；收到可信的
权利通知时可先下架相关内容或整个仓库。完整风险边界见[免责声明](DISCLAIMER.md)，投诉处理见
[权利通知与下架政策](TAKEDOWN.md)。

## Multiple accounts

Each account must run with its own state directory. This keeps the Apple
session, device identity, push state, and refresh status isolated. Copy
`accounts.example.json` to `accounts.json`, replace the placeholders locally,
and run:

```powershell
.\run-multi.ps1 -AccountsFile .\accounts.json
```

The script starts one unified hub at `18741` and one isolated dashboard and
worker per account on `18742`, `18743`, and so on. Credentials are passed
through the child process environment and are not placed on the command line.
Each account may require its own first SMS verification in its dashboard.
