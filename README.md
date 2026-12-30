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
go get github.com/owasp-amass/resolve@latest
```

## Usage

```go
// each question goes to the next of these, and is given up on after a second
p := resolve.NewServerPool(time.Second, nil, "8.8.8.8", "1.1.1.1", "9.9.9.9", "208.67.222.222")
defer func() {
	p.Stop()
	p.Conns.Close()
	p.Selector.Close()
}()

ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
defer cancel()

names := []string{"www.example.com", "www.example.net", "www.example.org"}
// room for every answer: one that finds the channel full is dropped
ch := make(chan *dns.Msg, len(names))
for _, name := range names {
	p.Query(ctx, utils.QueryMsg(name, dns.TypeA), ch)
}

for range names {
	resp := <-ch
	name := utils.RemoveLastDot(resp.Question[0].Name)
	if resp.Rcode == types.RcodeNoResponse {
		fmt.Printf("%s got no answer, and can be asked again\n", name)
		continue
	}
	for _, rr := range utils.AnswersByType(resp, dns.TypeA) {
		fmt.Printf("%s resolved to %s\n", name, rr.(*dns.A).A)
	}
}
```

With no addresses, `NewServerPool` starts at the root nameservers and asks the authoritative ones.

### Wildcards

A zone can answer for any name under it, so an answer does not show that a name exists. A
`wildcards.Detector` compares an answer with those for names made up at random.

```go
// the detector asks one nameserver about names that are unlikely to exist
ns := servers.NewNameserver("8.8.8.8")
sel := selectors.NewSingle(time.Second, ns)
defer sel.Close()
conns := conn.New(1, sel)
if conns == nil {
	fmt.Println("no socket could be opened")
	return
}
defer conns.Close()

ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
defer cancel()

p := pool.New(0, sel, conns, nil)
defer p.Stop()
resp, err := p.Exchange(ctx, utils.QueryMsg("www.example.com", dns.TypeA))
if err != nil {
	fmt.Println(err)
	return
}

detector := wildcards.NewDetector(ns, conns, nil)
if detector.WildcardDetected(ctx, resp, "example.com") {
	fmt.Println("example.com answers for any name, so this one may not exist")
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
reg := servers.NewRegistry(time.Second, 15) // at most 15 queries per second per nameserver
defer reg.Close()

var servs []types.Nameserver
for _, addr := range []string{"8.8.8.8", "1.1.1.1"} {
	ns, err := reg.Get(addr)
	if err != nil {
		fmt.Println(err)
		return
	}
	servs = append(servs, ns)
}

sel := selectors.NewSharedRoundRobin(servs...)
defer sel.Close()
local := conn.LocalAddr(netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("2001:db8::10"))
conns := conn.New(runtime.NumCPU(), sel, local)
if conns == nil {
	fmt.Println("the local address is not on a network interface")
	return
}
defer conns.Close()

p := pool.New(0, sel, conns, nil)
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
