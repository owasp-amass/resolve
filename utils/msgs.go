// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package utils

import (
	"crypto/rand"
	"net"
	"strings"

	"github.com/miekg/dns"
)

// RemoveLastDot removes the '.' at the end of the provided FQDN.
func RemoveLastDot(name string) string {
	sz := len(name)
	if sz > 0 && name[sz-1] == '.' {
		return name[:sz-1]
	}
	return name
}

// QueryMsg generates a message used for a forward DNS query.
func QueryMsg(name string, qtype uint16) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	//m.Extra = append(m.Extra, SetupOptions())
	return m
}

// ReverseMsg generates a message used for a reverse DNS query.
func ReverseMsg(addr string) *dns.Msg {
	if net.ParseIP(addr) != nil {
		if r, err := dns.ReverseAddr(addr); err == nil {
			return QueryMsg(r, dns.TypePTR)
		}
	}
	return nil
}

// WalkMsg generates a message used for a NSEC walk query.
func WalkMsg(name string, qtype uint16) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.SetEdns0(dns.DefaultMsgSize, true)
	return m
}

// SetupOptions returns the EDNS0_SUBNET option for hiding our location.
func SetupOptions() *dns.OPT {
	return &dns.OPT{
		Hdr: dns.RR_Header{
			Name:   ".",
			Rrtype: dns.TypeOPT,
			Class:  dns.DefaultMsgSize,
		},
		Option: []dns.EDNS0{&dns.EDNS0_SUBNET{
			Code:          dns.EDNS0SUBNET,
			Family:        1,
			SourceNetmask: 0,
			SourceScope:   0,
			Address:       net.ParseIP("0.0.0.0").To4(),
		}},
	}
}

// AnswersByType returns only the answers from the DNS Answer section matching the provided type.
func AnswersByType(msg *dns.Msg, qtype uint16) []dns.RR {
	var subset []dns.RR

	if len(msg.Answer) == 0 {
		return subset
	}

	for _, a := range msg.Answer {
		if a.Header().Rrtype == qtype {
			subset = append(subset, a)
		}
	}

	return subset
}

// Answers reports whether resp is an answer to the query: a response, with
// the query's ID, that asks what the query asked, by name, type and class
// (RFC 5452, section 9.1). A message that only shares the ID and the name
// is not one: it may be the query itself come back, an answer to another
// question, or a forgery, and none of them is given to whoever asked.
func Answers(query, resp *dns.Msg) bool {
	if query == nil || resp == nil || !resp.Response || resp.Id != query.Id ||
		len(query.Question) == 0 || len(resp.Question) == 0 {
		return false
	}
	asked, answered := query.Question[0], resp.Question[0]
	return asked.Qtype == answered.Qtype && asked.Qclass == answered.Qclass &&
		strings.EqualFold(RemoveLastDot(asked.Name), RemoveLastDot(answered.Name))
}

// MixCase returns name with each of its letters in a case chosen at random
// (DNS 0x20). A nameserver answers with the name as it was asked, so a
// forged answer must also guess the spelling: one more bit for every letter
// of the name, beside the message ID and the port. The randomness is the
// system's, not a generator an observer could follow.
func MixCase(name string) string {
	b := []byte(name)
	bits := make([]byte, len(b)/8+1)
	if _, err := rand.Read(bits); err != nil {
		return name
	}
	for i, c := range b {
		if lower := c | 0x20; lower >= 'a' && lower <= 'z' {
			if bits[i/8]>>(i%8)&1 == 1 {
				b[i] = lower &^ 0x20
			} else {
				b[i] = lower
			}
		}
	}
	return string(b)
}

// RestoreCase undoes MixCase in an answer: resp answers a question that
// was asked as asked and sent as sent, and its names are written as they
// would have come had the question gone out as it was asked.
//
// The question is given back as asked. In the records, a name that ends
// with the sent name, or with an end of it, letter for letter, has that end
// written as it was asked: a nameserver writes such a name by pointing at
// the question it was sent, so the mixed spelling is the question's and not
// the nameserver's. Every other name is left in the nameserver's spelling,
// as it always was.
func RestoreCase(resp *dns.Msg, sent, asked string) {
	if resp == nil || len(resp.Question) == 0 || len(sent) != len(asked) {
		return
	}
	resp.Question[0].Name = asked
	if sent == asked {
		return
	}
	// every end of the sent name, and the same end as it was asked
	ends := map[string]string{}
	for off, end := 0, false; !end; off, end = dns.NextLabel(sent, off) {
		ends[sent[off:]] = asked[off:]
	}
	restore := func(name *string) {
		n := *name
		for off, end := 0, false; !end; off, end = dns.NextLabel(n, off) {
			if as, ok := ends[n[off:]]; ok {
				*name = n[:off] + as
				return
			}
		}
	}

	for _, section := range [][]dns.RR{resp.Answer, resp.Ns, resp.Extra} {
		for _, rr := range section {
			if rr == nil {
				continue
			}
			restore(&rr.Header().Name)
			switch v := rr.(type) {
			case *dns.CNAME:
				restore(&v.Target)
			case *dns.DNAME:
				restore(&v.Target)
			case *dns.NS:
				restore(&v.Ns)
			case *dns.PTR:
				restore(&v.Ptr)
			case *dns.MX:
				restore(&v.Mx)
			case *dns.SRV:
				restore(&v.Target)
			case *dns.SOA:
				restore(&v.Ns)
				restore(&v.Mbox)
			case *dns.NSEC:
				restore(&v.NextDomain)
			case *dns.RRSIG:
				restore(&v.SignerName)
			}
		}
	}
}

// MixedCase reports whether name has a small letter and a capital one: a
// spelling no nameserver arrives at by writing names its own way.
func MixedCase(name string) bool {
	return name != strings.ToLower(name) && name != strings.ToUpper(name)
}
