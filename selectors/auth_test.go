// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package selectors

import (
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/owasp-amass/resolve/servers"
	"github.com/owasp-amass/resolve/types"
	"github.com/owasp-amass/resolve/utils"
)

// expiringServer is a stub nameserver with a working exchange manager, so a
// test can watch the selector expire its unanswered queries.
type expiringServer struct {
	*stubServer
	xchgs types.XchgManager
}

func (s *expiringServer) XchgManager() types.XchgManager { return s.xchgs }

func TestAuthoritativeAllReturnsTheNameservers(t *testing.T) {
	auth := NewAuthoritative(time.Hour, func(addr string) types.Nameserver {
		return newStubServer("192.0.2.1")
	})
	defer auth.Close()

	if l := len(auth.All()); l != len(rootIPs) {
		t.Errorf("All returned %d of the %d nameservers", l, len(rootIPs))
	}
}

func TestAuthoritativeCloseClosesTheNameservers(t *testing.T) {
	var stubs []*stubServer
	auth := NewAuthoritative(time.Hour, func(addr string) types.Nameserver {
		s := newStubServer("192.0.2.1")
		stubs = append(stubs, s)
		return s
	})

	auth.Close()
	for i, s := range stubs {
		if !s.closed {
			t.Errorf("closing the selector left nameserver %d open", i)
		}
	}
}

func TestAuthoritativeExpiresUnansweredQueries(t *testing.T) {
	stub := &expiringServer{
		stubServer: newStubServer("192.0.2.53"),
		xchgs:      servers.NewXchgMgr(),
	}
	auth := NewAuthoritative(25*time.Millisecond, func(addr string) types.Nameserver {
		return stub
	})
	defer auth.Close()

	ch := make(chan *dns.Msg, 1)
	req := types.NewRequest(utils.QueryMsg("ns.example", dns.TypeA), ch)
	req.SetSentAt(time.Now().Add(-time.Hour))
	if err := stub.xchgs.Add(req); err != nil {
		t.Fatalf("Add: %v", err)
	}

	select {
	case resp := <-ch:
		if resp.Rcode != types.RcodeNoResponse {
			t.Errorf("the expired query got rcode %d instead of no response", resp.Rcode)
		}
	case <-time.After(2 * time.Second):
		t.Error("the unanswered query was never expired")
	}
}

/*
func TestAuthGetResolver(t *testing.T) {
	r := NewResolvers()
	defer r.Stop()

	auth := r.pool.(*authNSSelector)
	r.SetTimeout(500 * time.Millisecond)
	res := auth.GetResolver("www.utica.edu")
	if res == nil {
		t.Errorf("Failed to obtain the resolver for www.utica.edu")
	}
}

func TestPopulateAuthServers(t *testing.T) {
	r := NewResolvers()
	defer r.Stop()

	auth := r.pool.(*authNSSelector)
	r.SetTimeout(500 * time.Millisecond)
	auth.populateAuthServers("utica.edu")
	if res, found := auth.fqdnToResolvers["utica.edu"]; !found || len(res) != 2 {
		t.Errorf("Failed to obtain the name servers")
	}
}

func TestServerNameToResolverObj(t *testing.T) {
	r := NewResolvers()
	defer r.Stop()

	auth := r.pool.(*authNSSelector)
	r.SetTimeout(500 * time.Millisecond)
	res := auth.serverNameToResolverObj("a.edu-servers.net", pickOneResolver(auth.rootResolvers))
	if res == nil {
		t.Errorf("Failed to obtain the resolver object for a.edu-servers.net")
	}
}

func TestGetNameServers(t *testing.T) {
	r := NewResolvers()
	defer r.Stop()

	wanted := stringset.New(
		"a.edu-servers.net",
		"b.edu-servers.net",
		"c.edu-servers.net",
		"d.edu-servers.net",
		"e.edu-servers.net",
		"f.edu-servers.net",
		"g.edu-servers.net",
		"h.edu-servers.net",
		"i.edu-servers.net",
		"j.edu-servers.net",
		"k.edu-servers.net",
		"l.edu-servers.net",
		"m.edu-servers.net",
	)

	auth := r.pool.(*authNSSelector)
	r.SetTimeout(500 * time.Millisecond)
	servers := auth.getNameServers("edu", pickOneResolver(auth.rootResolvers))
	if len(servers) == 0 {
		t.Errorf("Failed to obtain the .edu servers")
		return
	}
	got := stringset.New(servers...)

	wanted.Subtract(got)
	if wanted.Len() > 0 {
		t.Errorf("Failed to obtain the correct .edu servers")
	}
}
*/
