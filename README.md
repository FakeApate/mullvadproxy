# mullvadproxy

[![CI](https://github.com/fakeapate/mullvadproxy/actions/workflows/ci.yml/badge.svg)](https://github.com/fakeapate/mullvadproxy/actions/workflows/ci.yml)
[![codecov](https://codecov.io/github/FakeApate/mullvadproxy/graph/badge.svg?token=JXVG9RMPER)](https://codecov.io/github/FakeApate/mullvadproxy)
[![Go Report Card](https://goreportcard.com/badge/github.com/fakeapate/mullvadproxy)](https://goreportcard.com/report/github.com/fakeapate/mullvadproxy)
[![Go Reference](https://pkg.go.dev/badge/github.com/fakeapate/mullvadproxy.svg)](https://pkg.go.dev/github.com/fakeapate/mullvadproxy)
[![License](https://img.shields.io/github/license/fakeapate/mullvadproxy)](LICENSE)

Package mullvadproxy provides a client for the Mullvad VPN relay list API and helpers for selecting SOCKS5 proxies backed by Mullvad WireGuard relays.

## Example

```Go
maxWeight := 99
proxyCount := 10

ctx, cancel := context.WithCancel(context.Background())
defer cancel()

cfg := mullvadproxy.DefaultMullvadConfig()

connected, err := mullvadproxy.IsConnected(ctx)
if err != nil {
    log.Fatal(err)
}
if !connected {
    log.Fatal("not connected to Mullvad")
}

errs := mullvadproxy.StartUpdater(ctx, cfg)
go func() {
    for err := range errs {
        log.Println("updater:", err)
    }
}()

weightFilter := func(num int) bool { return num <= maxWeight }
relayFilter := mullvadproxy.RelayFilter{Weight: weightFilter}

proxies, err := mullvadproxy.SelectProxies(cfg, proxyCount, relayFilter)
```

## Development

Run `go generate` after changing a JSON schema. It requires `go-jsonschema`:

```sh
go install github.com/atombender/go-jsonschema@v0.24.1
go generate ./...
```

