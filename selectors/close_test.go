// Copyright © by Jeff Foley 2017-2027. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package selectors

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/owasp-amass/resolve/servers"
	"github.com/owasp-amass/resolve/types"
	"github.com/owasp-amass/resolve/utils"
)

// A selector can be closed while queries are sent and answers arrive. Under
// the race detector, what Close changes beneath them fails this test.
func TestCloseWhileInUse(t *testing.T) {
	for name, sel := range map[string]types.Selector{
		"round robin":   NewRoundRobin(time.Millisecond, servers.NewNameserver("192.0.2.1"), servers.NewNameserver("192.0.2.2")),
		"single":        NewSingle(time.Millisecond, servers.NewNameserver("192.0.2.1")),
		"authoritative": NewAuthoritative(time.Millisecond, servers.NewNameserver),
	} {
		t.Run(name, func(t *testing.T) {
			stop := make(chan struct{})
			var wg sync.WaitGroup
			for range 4 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for {
						select {
						case <-stop:
							return
						default:
						}
						_, _ = sel.Lookup("192.0.2.1")
						_ = sel.All()
						// the authoritative one asks the root servers
						if name == "authoritative" {
							continue
						}
						if ns, err := sel.Get("www.example.com"); err == nil && ns == nil {
							t.Error("no nameserver and no error were given")
						}
					}
				}()
			}
			time.Sleep(5 * time.Millisecond)
			sel.Close()
			time.Sleep(5 * time.Millisecond)
			close(stop)
			wg.Wait()
		})
	}
}

// sentConn takes every message and answers none.
type sentConn struct{}

func (sentConn) Close()                                    {}
func (sentConn) WriteMsg(*dns.Msg, types.Nameserver) error { return nil }

// A query of the authoritative selector's nameservers that gets no answer is
// given up on after the timeout, and at once when the selector is closed.
func TestAuthoritativeEndsUnansweredQueries(t *testing.T) {
	ask := func(sel types.Selector) chan *dns.Msg {
		t.Helper()
		all := sel.All()
		if len(all) != len(rootIPs) {
			t.Fatalf("%d nameservers are listed, want the %d root servers", len(all), len(rootIPs))
		}
		ch := make(chan *dns.Msg, 1)
		req := types.NewRequest(utils.QueryMsg("www.example.com", dns.TypeA), ch)
		if err := all[0].SendRequest(context.Background(), req, sentConn{}); err != nil {
			t.Fatal(err)
		}
		req.SetSentAt(time.Now())
		return ch
	}
	ended := func(ch chan *dns.Msg) bool {
		select {
		case resp := <-ch:
			return resp.Rcode == types.RcodeNoResponse
		case <-time.After(5 * time.Second):
			return false
		}
	}

	sel := NewAuthoritative(50*time.Millisecond, servers.NewNameserver)
	if !ended(ask(sel)) {
		t.Error("a query that got no answer never ended")
	}
	sel.Close()

	sel = NewAuthoritative(time.Hour, servers.NewNameserver)
	ch := ask(sel)
	sel.Close()
	if !ended(ch) {
		t.Error("closing the selector left a query waiting")
	}
}

// Nameservers found by different names at one address are one nameserver:
// the one its answers are given to.
func TestAuthoritativeKeepsOneNameserverPerAddress(t *testing.T) {
	sel := NewAuthoritative(time.Hour, servers.NewNameserver)
	defer sel.Close()

	sel.Lock()
	sel.fqdnToNSs["example.com"] = sel.roots
	sel.fqdnToServers["www.example.com"] = []string{"ns1.example.net", "ns2.example.net"}
	sel.serverToNSs["ns1.example.net"] = servers.NewNameserver("192.0.2.7")
	sel.serverToNSs["ns2.example.net"] = servers.NewNameserver("192.0.2.7")
	sel.populateFromLabel("www.example.com", "www.example.com", sel.roots)
	found := sel.fqdnToNSs["www.example.com"]
	sel.Unlock()

	known, err := sel.Lookup("192.0.2.7")
	if err != nil || len(found) != 1 || found[0] != known {
		t.Errorf("the name's nameservers are %v, and the address's is %v (%v)", found, known, err)
	}
}
