# swii.sh Go SDK

[![Go Reference](https://pkg.go.dev/badge/github.com/swii-sh/swii.sh-sdk-go.svg)](https://pkg.go.dev/github.com/swii-sh/swii.sh-sdk-go)
[![Website](https://img.shields.io/badge/website-swii.sh-38bdf8?style=flat-square&labelColor=0b0e14)](https://swii.sh/sdk/go/)
[![Docs](https://img.shields.io/badge/docs-swii.sh%2Fdocs-34d399?style=flat-square&labelColor=0b0e14)](https://swii.sh/docs/)

Embed [swii.sh](https://swii.sh) (`swiish`) zero-trust ingress directly in your Go application. Your app dials out to the gateway over QUIC, so it needs no public IP, no open inbound ports, and no sidecar. See the [Go SDK guide](https://swii.sh/sdk/go/), [full documentation](https://swii.sh/docs/), and [tunnel comparisons](https://swii.sh/compare/).

## Install

```bash
go get github.com/swii-sh/swii.sh-sdk-go
```

## Quick Start

```go
package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os/signal"
	"syscall"

	swiish "github.com/swii-sh/swii.sh-sdk-go"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if id, ok := swiish.RequestIdentity(r); ok {
			fmt.Fprintf(w, "Hello %s!\n", id.Email)
			return
		}
		fmt.Fprintln(w, "Hello from Go over swiish!")
	})

	// Reads SWIISH_GATEWAY, SWIISH_ORG (or SWIISH_NETWORK_ID), SWIISH_AUTH_TOKEN,
	// SWIISH_PORTAL_NAME, and optional SWIISH_DOMAIN / SWIISH_PORTAL_TLS_ENABLED / SWIISH_PORTAL_SNI.
	log.Fatal(swiish.ListenAndServeHTTP(ctx, swiish.Config{
		Org:  "acme",   // → https://my-app.acme.swii.sh
		Name: "my-app",
	}, mux))
}
```

## Multitenant Organizations & Custom Domains

In multitenant mode, every organization gets an isolated runtime (`network.Network` + `secrets.Registry`), encrypted DNS TXT state (`_swiish.<org>.swii.sh`), and org-scoped TLS storage:

- **Platform portals**: `https://<name>.<org>.swii.sh` (set `Org` or `SWIISH_ORG` with an org-bound `swt1.` token)
- **Custom-domain portals**: `https://<name>.<domain>` (without the org slug) — verify domain ownership via `_swiish.<domain>` TXT record and choose any of 5 TLS modes (`managed_acme`, `custom_acme`, `byoc`, `ssm`, or zero-knowledge `passthrough`).

```go
err := swiish.ListenAndServeHTTP(ctx, swiish.Config{
	Org:    "acme",
	Domain: "acme.com", // derives SNI "my-app.acme.com" (no org slug)
	Name:   "my-app",
	PortalTLS: &swiish.PortalTLSConfig{
		Enabled: true,
	},
	OIDC: &swiish.OIDCConfig{
		Issuer:   "https://authpole.swii.sh/organizations/acme",
		ClientID: "my-app",
	},
}, mux)
```

For lower-level protocols (`tcp`, `ssh`, or custom `http.Server`), call `swiish.Listen(ctx, cfg)` to obtain a `net.Listener`. Use `ConnContext: swiish.ConnContext(nil)` on your `http.Server` to keep `swiish.RequestIdentity(r)` and `swiish.RequestProof(r)` working.

## Shared Protobuf Types

Wire and proof protobuf structs come from [`swii-sh/swii.sh-proto`](https://github.com/swii-sh/swii.sh-proto).

## License

[MIT](LICENSE)
