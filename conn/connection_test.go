// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package conn

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/owasp-amass/resolve/types"
)

// heard is a nameserver that counts the messages it is given.
type heard struct {
	addr *net.UDPAddr
	n    atomic.Int32
}

func (h *heard) Address() *net.UDPAddr                                        { return h.addr }
func (h *heard) XchgManager() types.XchgManager                               { return nil }
func (h *heard) RateMonitor() types.RateTrack                                 { return nil }
func (h *heard) SendRequest(context.Context, types.Request, types.Conn) error { return nil }
func (h *heard) RequestResponse(*dns.Msg, time.Time)                          { h.n.Add(1) }
func (h *heard) Close()                                                       {}
func (h *heard) NsecTraversal(context.Context, string, types.Conn) ([]*dns.NSEC, error) {
	return nil, nil
}

// A message is the nameserver's only when it came from the port the queries
// are sent to: one from another port of the nameserver's address is dropped.
func TestAMessageFromAnotherPortIsNotTheNameservers(t *testing.T) {
	ns := &heard{addr: &net.UDPAddr{IP: net.ParseIP("192.0.2.53"), Port: 53}}
	c := newConnection(nil, func(addr string) (types.Nameserver, error) { return ns, nil })
	if c == nil {
		t.Fatal("no connection was opened")
	}
	defer c.close()

	msg := new(dns.Msg)
	msg.SetQuestion("www.example.com.", dns.TypeA)
	msg.Response = true

	c.processResponse(msg, &net.UDPAddr{IP: net.ParseIP("192.0.2.53"), Port: 5353}, time.Now())
	c.processResponse(msg, &net.UDPAddr{IP: net.ParseIP("192.0.2.53"), Port: 0}, time.Now())
	if n := ns.n.Load(); n != 0 {
		t.Fatalf("%d messages from other ports were given to the nameserver", n)
	}

	c.processResponse(msg, &net.UDPAddr{IP: net.ParseIP("192.0.2.53"), Port: 53}, time.Now())
	if n := ns.n.Load(); n != 1 {
		t.Errorf("the nameserver's own message was given to it %d times", n)
	}
}
