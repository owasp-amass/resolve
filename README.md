![GitHub Test Status](https://github.com/owasp-amass/resolve/workflows/tests/badge.svg)
[![GoDoc](https://img.shields.io/static/v1?label=godoc&message=reference&color=blue)](https://pkg.go.dev/github.com/owasp-amass/resolve?tab=overview)
[![License](https://img.shields.io/github/license/owasp-amass/resolve)](https://www.apache.org/licenses/LICENSE-2.0)
[![CodeFactor](https://www.codefactor.io/repository/github/owasp-amass/resolve/badge)](https://www.codefactor.io/repository/github/owasp-amass/resolve)
[![Maintainability](https://api.codeclimate.com/v1/badges/35fb58e657b0f94870b0/maintainability)](https://codeclimate.com/github/owasp-amass/resolve/maintainability)

# Leverage Many Recursive DNS Servers

Designed to support DNS brute-forcing with minimal system resources:

- Easy to send a large number of queries concurrently
- Hundreds of DNS nameservers can easily be leveraged
- A minimal number of goroutines are employed by the package
- Provides features like DNS wildcard detection and NSEC traversal

## Installation [![Go Version](https://img.shields.io/github/go-mod/go-version/owasp-amass/resolve)](https://golang.org/dl/)

```bash
go get -v -u github.com/owasp-amass/resolve@main
```

## Usage

```go
qps := 15
var nameservers = []string{
	"8.8.8.8",        // Google
	"1.1.1.1",        // Cloudflare
	"9.9.9.9",        // Quad9
	"208.67.222.222", // Cisco OpenDNS
	"84.200.69.80",   // DNS.WATCH
	"64.6.64.6",      // Neustar DNS
	"8.26.56.26",     // Comodo Secure DNS
	"205.171.3.65",   // Level3
	"134.195.4.2",    // OpenNIC
	"185.228.168.9",  // CleanBrowsing
	"76.76.19.19",    // Alternate DNS
	"37.235.1.177",   // FreeDNS
	"77.88.8.1",      // Yandex.DNS
	"94.140.14.140",  // AdGuard
	"38.132.106.139", // CyberGhost
	"74.82.42.42",    // Hurricane Electric
	"76.76.2.0",      // ControlD
}
r := resolve.NewResolvers()
_ = r.AddResolvers(qps, nameservers...)
defer r.Stop()

ctx, cancel := context.WithTimeout(context.Background(), 30 * time.Second)
defer cancel()

ch := make(chan *dns.Msg, 100)
go func() {
	for _, name := range names {
		r.Query(ctx, resolve.QueryMsg(name, 1), ch)
	}
}()

for {
	select {
	case <-ctx.Done():
		return
	case resp := <-ch:
		if resp.Rcode == dns.RcodeSuccess && len(resp.Answer) > 0 {
			ans := ExtractAnswers(resp)
			domain, err := publicsuffix.EffectiveTLDPlusOne(ans[0].Name)

			if err == nil && !r.WildcardDetected(ctx, resp, domain) {
				fmt.Printf("%s resolved to %s\n", ans[0].Name, ans[0].Data)
			}
		}
	}
}
```

### Sharing nameservers between pools

A `servers.Registry` holds one nameserver per address for any number of pools, so a cap on the
queries per second sent to each nameserver holds across all of them. The registry expires the
unanswered queries itself, and `selectors.NewSharedRoundRobin` selects its nameservers without
closing them when a pool is done. `conn.LocalAddr` binds a pool's UDP sockets to local addresses,
one per IP version, so its queries leave through the network interface that has them; a
nameserver whose IP version has no address is not reached.

```go
reg := servers.NewRegistry(250*time.Millisecond, 15) // at most 15 queries per second per nameserver
defer reg.Close()

var servs []types.Nameserver
for _, addr := range []string{"8.8.8.8", "1.1.1.1"} {
	ns, err := reg.Get(addr)
	if err != nil {
		return err
	}
	servs = append(servs, ns)
}

sel := selectors.NewSharedRoundRobin(servs...)
conns := conn.New(runtime.NumCPU(), sel, conn.LocalAddr(netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("2001:db8::10")))
if conns == nil {
	return errors.New("the local address is not on a network interface")
}
p := pool.New(0, sel, conns, nil)
defer conns.Close()
defer p.Stop()
```

### Answers that are not the nameserver's

A UDP answer is given to a request only when it answers it: it comes from the nameserver's
address and port, and has the request's ID, name, type and class. A message that does not is
dropped, and the request goes on waiting for the one that does.

The name of every question is also sent in a mix of small letters and capitals chosen at random
for that question (`utils.MixCase`, known as DNS 0x20). A nameserver answers with the name as it
was asked, so a forged answer has to guess the spelling as well: one more bit for every letter of
the name. Once a nameserver has answered in the spelling it was sent, an answer of its in any
other spelling is dropped. The answers of a nameserver that never uses the sent spelling are taken
as before, and one that stops using it is taken at its word again after eight such answers in a
row, so neither looks as if it were down.

None of this shows to whoever asked. The answer is given with the name as it was asked, in the
question and in the records that repeat it (`utils.RestoreCase`). A truncated answer is asked
for again over TCP, with the name as it was asked.

## Licensing [![License](https://img.shields.io/github/license/owasp-amass/resolve)](https://www.apache.org/licenses/LICENSE-2.0)

This program is free software: you can redistribute it and/or modify it under the terms of the [Apache license](LICENSE).
