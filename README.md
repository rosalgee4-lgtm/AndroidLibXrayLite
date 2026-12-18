# AndroidLibXrayLite

> [!NOTE]
> 这是 [2dust/AndroidLibXrayLite](https://github.com/2dust/AndroidLibXrayLite) 的自用分支，供 [v2rayNG 分支](https://github.com/rosalgee4-lgtm/v2rayNG) 使用。标签在上游版本后加 `-relay.N`（例如 `v26.12.11-relay.1`），`libv2ray.aar` 发布在本仓库的 [Releases](https://github.com/rosalgee4-lgtm/AndroidLibXrayLite/releases)。

## 本分支新增

`relay/` 包为 Xray-core 不支持的四种协议提供客户端，以本机 SOCKS5 中继的形式供 Xray 出站：

| 协议 | 实现 | UDP |
|---|---|---|
| AnyTLS（TLS / REALITY） | sing-anytls；REALITY 使用 Xray 自带的客户端 | UDP-over-TCP v2 |
| NaiveProxy | HTTP/2 CONNECT，带 NaiveProxy 填充 | 无 |
| Juicity | QUIC，自行实现（默认 BBR 拥塞控制） | 有 |
| Snell v1–v5（http / tls 混淆） | mihomo 的 snell 传输 | v3 及以上 |

新增接口：

- `CoreController.StartRelay(configJSON) (int32, error)`：启动一个中继并返回端口。中继需要 `socksUser` / `socksPass`，在 `StopLoop` 或 `StartLoop` 失败时关闭。
- `MeasureOutboundDelayWithRelays(config, relaysJSON, url)`：测速时临时启动所需中继，测完即关。

`relay` 包的 `TestPanelInterop` 会对 3x-ui 的服务端逐个做 TCP 和 UDP 互通测试；没有该测试服务端时自动跳过。

---

## Build requirements
* JDK
* Android SDK
* Android NDK
* Go
* gomobile

Install the latest stable Android SDK Platform and NDK through the SDK Manager.
Set `ANDROID_HOME` to your Android SDK directory. Install the latest Gomobile
with `go install golang.org/x/mobile/cmd/gomobile@latest` and put Go's binary
directory on `PATH`.

## Build instructions
1. `git clone [repo] && cd AndroidLibXrayLite`
2. `gomobile init`
3. `go mod tidy -v`
4. `gomobile bind -v -androidapi 24 -trimpath -ldflags='-s -w -buildid= -checklinkname=0' ./`
