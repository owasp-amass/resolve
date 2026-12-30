// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package resolve_test

import (
	"context"
	"fmt"
	"net/netip"
	"runtime"
	"time"

	"github.com/miekg/dns"
	"github.com/owasp-amass/resolve"
	"github.com/owasp-amass/resolve/conn"
	"github.com/owasp-amass/resolve/pool"
	"github.com/owasp-amass/resolve/selectors"
	"github.com/owasp-amass/resolve/servers"
	"github.com/owasp-amass/resolve/types"
	"github.com/owasp-amass/resolve/utils"
	"github.com/owasp-amass/resolve/wildcards"
)

// The README shows the bodies of these examples, and TestReadmeExamples
// holds the two to the same text. They ask public nameservers, so they are
// compiled and not run.

func Example() {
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
}

func Example_wildcards() {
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
}

func Example_sharedNameservers() {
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
}
