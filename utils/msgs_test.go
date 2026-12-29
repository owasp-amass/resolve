// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package utils

import (
	"net"
	"testing"

	"github.com/miekg/dns"
)

func TestAnswersByType(t *testing.T) {
	data := []string{"192.168.1.1", "192.168.1.1", "2001:db8:0:1:1:1:1:1"}
	m := new(dns.Msg)
	m.SetReply(QueryMsg("test.caffix.net", dns.TypeA))
	m.Answer = make([]dns.RR, 3)
	m.Answer[0] = &dns.A{Hdr: dns.RR_Header{Name: m.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP(data[0])}
	m.Answer[1] = &dns.A{Hdr: dns.RR_Header{Name: m.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP(data[1])}
	m.Answer[2] = &dns.AAAA{Hdr: dns.RR_Header{Name: m.Question[0].Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET}, AAAA: net.ParseIP(data[2])}

	ans := AnswersByType(m, dns.TypeA)
	if l := len(ans); l != 2 {
		t.Errorf("Returned %d answers and expected %d", l, 2)
		return
	}
}

// A message answers a query only as a response with its ID that asks what
// it asked.
func TestAnswers(t *testing.T) {
	query := QueryMsg("www.example.com", dns.TypeA)
	answer := func(change func(*dns.Msg)) *dns.Msg {
		m := new(dns.Msg)
		m.SetReply(query)
		if change != nil {
			change(m)
		}
		return m
	}

	for name, tc := range map[string]struct {
		resp *dns.Msg
		want bool
	}{
		"the answer":            {answer(nil), true},
		"the name in capitals":  {answer(func(m *dns.Msg) { m.Question[0].Name = "WWW.Example.COM." }), true},
		"the query come back":   {query.Copy(), false},
		"another ID":            {answer(func(m *dns.Msg) { m.Id++ }), false},
		"another type":          {answer(func(m *dns.Msg) { m.Question[0].Qtype = dns.TypeAAAA }), false},
		"another class":         {answer(func(m *dns.Msg) { m.Question[0].Qclass = dns.ClassCHAOS }), false},
		"another name":          {answer(func(m *dns.Msg) { m.Question[0].Name = "mail.example.com." }), false},
		"no question":           {answer(func(m *dns.Msg) { m.Question = nil }), false},
		"nothing":               {nil, false},
		"a truncated answer":    {answer(func(m *dns.Msg) { m.Truncated = true }), true},
		"an answer of an error": {answer(func(m *dns.Msg) { m.Rcode = dns.RcodeServerFailure }), true},
	} {
		if got := Answers(query, tc.resp); got != tc.want {
			t.Errorf("%s: Answers = %t, want %t", name, got, tc.want)
		}
	}
	if Answers(nil, answer(nil)) {
		t.Error("a message answered no query")
	}
}
