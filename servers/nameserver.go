// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package servers

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/miekg/dns"
	"github.com/owasp-amass/resolve/types"
	"github.com/owasp-amass/resolve/utils"
)

func NewNameserver(addr string) types.Nameserver {
	return newNameserver(addr)
}

func newNameserver(addr string) *nameserver {
	if _, _, err := net.SplitHostPort(addr); err != nil {
		// Add the default port number to the IP address
		addr = net.JoinHostPort(addr, "53")
	}

	var ns *nameserver
	if uaddr, err := net.ResolveUDPAddr("udp", addr); err == nil {
		ns = &nameserver{
			addr:  uaddr,
			xchgs: NewXchgMgr(),
			rate:  newRateTrack(),
		}
	}
	return ns
}

func (ns *nameserver) Address() *net.UDPAddr {
	return ns.addr
}

func (ns *nameserver) XchgManager() types.XchgManager {
	return ns.xchgs
}

func (ns *nameserver) RateMonitor() types.RateTrack {
	return ns.rate
}

func (ns *nameserver) Close() {
	// Drain the xchgs of all messages and allow callers to return
	for _, req := range ns.xchgs.RemoveAll() {
		go func(req types.Request) {
			req.NoResponse()
			req.Release()
		}(req)
	}
}

func (ns *nameserver) SendRequest(ctx context.Context, req types.Request, conns types.Conn) error {
	if req.Message() == nil {
		return errors.New("the request message is nil")
	}
	msg := req.Message().Copy()
	// the name is sent in mixed case, which the answer is expected to come
	// back in (utils.MixCase); the request keeps the name as it was asked
	sent := utils.MixCase(msg.Question[0].Name)
	msg.Question[0].Name = sent

	req.SetServer(ns)
	if err := ns.xchgs.AddSent(req, sent); err != nil {
		return err
	}
	// The request is now registered in xchgs. If the rate limiter aborts
	// (a cancelled or expired context), remove it again before returning:
	// otherwise the caller releases the request back to the pool while it is
	// still reachable in xchgs, and a later response delivers to the reused
	// request and double-releases it.
	if err := ns.rate.Wait(ctx, msg.Question[0].Qtype); err != nil {
		ns.xchgs.Remove(msg.Id, msg.Question[0].Name)
		return err
	}
	if err := conns.WriteMsg(msg, ns); err != nil {
		msg := req.Message()

		if _, found := ns.xchgs.Remove(msg.Id, msg.Question[0].Name); found {
			return err
		}
	}
	return nil
}

// RequestResponse gives a message that came from the nameserver to the
// request it answers. A message that answers none of the requests waiting
// (it is no response, or asks another type or class than the request with
// its ID and name) is dropped, and the request goes on waiting.
func (ns *nameserver) RequestResponse(resp *dns.Msg, at time.Time) {
	req, sent, found := ns.xchgs.RemoveAnswered(resp, ns.echo.takes)
	if !found {
		return
	}
	// whoever asked is given the names in the letters it asked with
	utils.RestoreCase(resp, sent, req.Message().Question[0].Name)

	rtt := at.Sub(req.SentAt())
	ns.rate.ReportResponse(resp.Question[0].Qtype, resp.Rcode, rtt)

	if resp.Truncated {
		// The name goes over TCP as it was asked. The answer comes on a
		// connection this side opened, which a forger who is not on the
		// path cannot write to, and one who is reads the spelling too.
		utils.TCPExchange(req, 3*time.Second)
		return
	}

	req.SendResponse(resp)
	req.Release()
}
