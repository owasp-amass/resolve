// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package utils

import (
	"net"
	"strings"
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

// A name in mixed case reads the same and differs only in the case of its
// letters; what is no letter is left alone, and the spelling is not the
// same every time.
func TestMixCase(t *testing.T) {
	const name = "www-1.mail.example.com."
	seen := map[string]bool{}
	for range 64 {
		got := MixCase(name)
		if !strings.EqualFold(got, name) || len(got) != len(name) {
			t.Fatalf("MixCase(%q) = %q", name, got)
		}
		for i := range got {
			if c := name[i]; (c < 'a' || c > 'z') && got[i] != c {
				t.Fatalf("MixCase changed %q at %d: %q", name, i, got)
			}
		}
		seen[got] = true
	}
	if len(seen) < 32 {
		t.Errorf("64 spellings of an 18-letter name were only %d different ones", len(seen))
	}
	// every letter is spelled both ways sooner or later
	for i := range name {
		if name[i] < 'a' || name[i] > 'z' {
			continue
		}
		var lower, upper bool
		for s := range seen {
			lower, upper = lower || s[i] == name[i], upper || s[i] != name[i]
		}
		if !lower || !upper {
			t.Errorf("the letter at %d of %q was always spelled one way", i, name)
		}
	}
	for _, same := range []string{"", ".", "198.51.100.7", "1.0.0.127."} {
		if got := MixCase(same); got != same {
			t.Errorf("MixCase(%q) = %q", same, got)
		}
	}
	if got := MixCase("WWW.EXAMPLE.COM."); !strings.EqualFold(got, "www.example.com.") {
		t.Errorf("a name in capitals became %q", got)
	}
}

// An answer to a name sent in mixed case is given back as the name was
// asked: the question, and in the records every name that ends in the sent
// spelling, which the nameserver wrote by pointing at the question. A name
// in the nameserver's own spelling is left as it wrote it.
func TestRestoreCase(t *testing.T) {
	const asked, sent = "www.example.com.", "wWw.ExAmPlE.cOm."
	rr := func(s string) dns.RR {
		r, err := dns.NewRR(s)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	resp := new(dns.Msg)
	resp.SetQuestion(sent, dns.TypeA)
	resp.Response = true
	resp.Answer = []dns.RR{
		rr("wWw.ExAmPlE.cOm. 60 IN CNAME ExAmPlE.cOm."),
		rr("ExAmPlE.cOm. 60 IN A 198.51.100.7"),
		rr("wWw.ExAmPlE.cOm. 60 IN CNAME Edge.CDN.example.net."),
		rr("_sip._tcp.wWw.ExAmPlE.cOm. 60 IN SRV 1 1 5060 Sip.ExAmPlE.cOm."),
	}
	resp.Ns = []dns.RR{
		rr("ExAmPlE.cOm. 60 IN NS NS1.ExAmPlE.cOm."),
		rr("ExAmPlE.cOm. 60 IN SOA NS1.Other.example. Hostmaster.EXAMPLE.cOm. 1 2 3 4 5"),
		rr("ExAmPlE.cOm. 60 IN MX 10 Mail.Example.Com."),
	}
	resp.Extra = []dns.RR{rr("cOm. 60 IN NS a.gtld-servers.net."), nil}

	RestoreCase(resp, sent, asked)

	if got := resp.Question[0].Name; got != asked {
		t.Errorf("the question is %q", got)
	}
	want := []string{
		"www.example.com.\t60\tIN\tCNAME\texample.com.",
		"example.com.\t60\tIN\tA\t198.51.100.7",
		"www.example.com.\t60\tIN\tCNAME\tEdge.CDN.example.net.",
		"_sip._tcp.www.example.com.\t60\tIN\tSRV\t1 1 5060 Sip.example.com.",
		"example.com.\t60\tIN\tNS\tNS1.example.com.",
		// only the end that is spelled as it was sent is the question's
		"example.com.\t60\tIN\tSOA\tNS1.Other.example. Hostmaster.EXAMPLE.com. 1 2 3 4 5",
		"example.com.\t60\tIN\tMX\t10 Mail.Example.Com.",
		"com.\t60\tIN\tNS\ta.gtld-servers.net.",
	}
	var got []string
	for _, section := range [][]dns.RR{resp.Answer, resp.Ns, resp.Extra} {
		for _, r := range section {
			if r != nil {
				got = append(got, r.String())
			}
		}
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("the records are\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// a nameserver that answered in its own spelling: only the question
	own := new(dns.Msg)
	own.SetQuestion("WWW.Example.COM.", dns.TypeA)
	own.Answer = []dns.RR{rr("WWW.Example.COM. 60 IN A 198.51.100.7")}
	RestoreCase(own, sent, asked)
	if own.Question[0].Name != asked || own.Answer[0].Header().Name != "WWW.Example.COM." {
		t.Errorf("an answer in the nameserver's spelling became %v %v", own.Question, own.Answer)
	}

	RestoreCase(nil, sent, asked)
	RestoreCase(new(dns.Msg), sent, asked)
	RestoreCase(resp, "short.", asked)
}

func TestMixedCase(t *testing.T) {
	for name, want := range map[string]bool{
		"wWw.example.com.": true, "www.example.com.": false, "WWW.EXAMPLE.COM.": false,
		"7.100.51.198.": false, "": false, "7.A.b.": true,
	} {
		if got := MixedCase(name); got != want {
			t.Errorf("MixedCase(%q) = %v", name, got)
		}
	}
}

// Whatever spelling a name is sent in, an answer that repeats it comes back
// as the name was asked.
func TestRestoreCaseUndoesMixCase(t *testing.T) {
	for _, asked := range []string{
		"www.example.com.", "WWW.Example.COM.", "a.b.c.d.e.example.", "xn--bcher-kva.example.",
		`dotted\.label.example.com.`, "_dmarc.example.com.", "7.100.51.198.in-addr.arpa.", "com.", ".",
	} {
		for range 32 {
			sent := MixCase(asked)
			resp := new(dns.Msg)
			resp.SetQuestion(sent, dns.TypeNS)
			resp.Response = true
			resp.Answer = []dns.RR{
				&dns.NS{Hdr: dns.RR_Header{Name: sent, Rrtype: dns.TypeNS, Class: dns.ClassINET}, Ns: "ns1." + sent},
			}
			RestoreCase(resp, sent, asked)

			want := "ns1." + asked
			if asked == "." {
				want = "ns1.."
			}
			if resp.Question[0].Name != asked || resp.Answer[0].Header().Name != asked {
				t.Fatalf("%q sent as %q came back as %q and %q", asked, sent, resp.Question[0].Name, resp.Answer[0].Header().Name)
			}
			if got := resp.Answer[0].(*dns.NS).Ns; got != want {
				t.Fatalf("%q sent as %q: the name under it came back as %q", asked, sent, got)
			}
		}
	}
}
