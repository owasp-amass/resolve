// Copyright © by Jeff Foley 2017-2027. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package servers

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/owasp-amass/resolve/types"
	"github.com/owasp-amass/resolve/utils"
)

// failConn is a types.Conn whose writes always fail.
type failConn struct{}

func (failConn) Close()                                    {}
func (failConn) WriteMsg(*dns.Msg, types.Nameserver) error { return errors.New("write failed") }

// TestSendRequestErrorRemovesFromXchgs verifies that when a send fails the
// request is not left registered in the nameserver's exchange manager. A
// leaked request is a correctness hazard: the caller releases it back to the
// sync.Pool, and a later response can then match the recycled request,
// deliver to the wrong channel, and release it a second time.
func TestSendRequestErrorRemovesFromXchgs(t *testing.T) {
	ns := newNameserver("127.0.0.1")
	if ns == nil {
		t.Fatal("failed to create the nameserver")
	}

	msg := utils.QueryMsg("example.com", dns.TypeA)
	req := types.NewRequest(msg, make(chan *dns.Msg, 1))

	if err := ns.SendRequest(context.Background(), req, failConn{}); err == nil {
		t.Fatal("SendRequest did not report the write failure")
	}
	if _, found := ns.XchgManager().Remove(msg.Id, msg.Question[0].Name); found {
		t.Fatal("a failed request was left in the exchange manager")
	}
}

// TestSendRequestNilMessage confirms a nil message is rejected before the
// request is ever registered.
func TestSendRequestNilMessage(t *testing.T) {
	ns := newNameserver("127.0.0.1")
	if ns == nil {
		t.Fatal("failed to create the nameserver")
	}

	req := types.NewRequest(nil, make(chan *dns.Msg, 1))
	if err := ns.SendRequest(context.Background(), req, failConn{}); err == nil {
		t.Fatal("SendRequest accepted a request with a nil message")
	}
}

// okConn is a types.Conn whose writes succeed and go nowhere.
type okConn struct{}

func (okConn) Close()                                    {}
func (okConn) WriteMsg(*dns.Msg, types.Nameserver) error { return nil }

// A message that shares a request's ID and name without answering it is
// dropped, and the request goes on waiting: the query itself come back, an
// answer to another type or class, another ID. The answer is then still
// delivered. Before, any message with the ID and the name was taken for the
// answer, and used the request up.
func TestOnlyTheAnswerIsGivenToARequest(t *testing.T) {
	ns := newNameserver("127.0.0.1")
	if ns == nil {
		t.Fatal("failed to create the nameserver")
	}

	msg := utils.QueryMsg("www.example.com", dns.TypeA)
	ch := make(chan *dns.Msg, 1)
	req := types.NewRequest(msg, ch)
	if err := ns.SendRequest(context.Background(), req, okConn{}); err != nil {
		t.Fatal(err)
	}

	reply := func(change func(*dns.Msg)) *dns.Msg {
		m := new(dns.Msg)
		m.SetReply(msg)
		if change != nil {
			change(m)
		}
		return m
	}
	for name, forged := range map[string]*dns.Msg{
		"the query come back": msg.Copy(),
		"another type":        reply(func(m *dns.Msg) { m.Question[0].Qtype = dns.TypeAAAA }),
		"another class":       reply(func(m *dns.Msg) { m.Question[0].Qclass = dns.ClassCHAOS }),
		"another ID":          reply(func(m *dns.Msg) { m.Id++ }),
	} {
		ns.RequestResponse(forged, time.Now())
		select {
		case <-ch:
			t.Fatalf("%s was given to the request as its answer", name)
		default:
		}
	}

	ns.RequestResponse(reply(func(m *dns.Msg) { m.Question[0].Name = "WWW.example.com." }), time.Now())
	select {
	case got := <-ch:
		if got == nil || !got.Response {
			t.Errorf("the request was answered with %v", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the answer was not given to the request: a message before it used the request up")
	}
	if _, found := ns.XchgManager().Remove(msg.Id, msg.Question[0].Name); found {
		t.Error("the answered request is still waiting")
	}
}
