// Copyright © by Jeff Foley 2017-2027. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package servers

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/owasp-amass/resolve/types"
	"github.com/owasp-amass/resolve/utils"
)

// A nameserver is taken at its word in any spelling until it has echoed
// one, is then held to the spelling it is sent, and is taken at its word
// again when it has plainly stopped echoing.
func TestSpelling(t *testing.T) {
	var s spelling
	for range 3 {
		if !s.takes(false, true) {
			t.Fatal("an answer of a nameserver that never echoed was dropped")
		}
	}
	// a spelling all in one case comes back the same from any nameserver:
	// it is taken, and it does not show that the nameserver echoes
	if !s.takes(true, false) || !s.takes(false, true) {
		t.Fatal("a spelling in one case was read as an echo")
	}
	if !s.takes(true, true) {
		t.Fatal("an answer in the sent spelling was dropped")
	}
	for i := range maxUnechoed {
		if s.takes(false, true) {
			t.Fatalf("answer %d in another spelling was taken from a nameserver that echoes", i+1)
		}
		if i == 2 && !s.takes(true, true) {
			t.Fatal("an answer in the sent spelling was dropped")
		}
	}
	// the echo in between started the count again
	if s.takes(false, true) || s.takes(false, true) || s.takes(false, true) {
		t.Fatal("the count of other spellings was not started again by an echo")
	}
	if !s.takes(true, false) {
		t.Fatal("an answer in the sent spelling was dropped")
	}
	if !s.takes(false, true) {
		t.Errorf("a nameserver that stopped echoing is still held to the spelling after %d answers", maxUnechoed)
	}
}

// sentConn is a types.Conn that keeps what was written to it.
type sentConn struct{ msgs []*dns.Msg }

func (c *sentConn) Close() {}
func (c *sentConn) WriteMsg(m *dns.Msg, _ types.Nameserver) error {
	c.msgs = append(c.msgs, m)
	return nil
}

// ask sends a query for the name and returns the message that went out and
// the channel its answer comes on.
func ask(t *testing.T, ns *nameserver, conn *sentConn, name string) (*dns.Msg, chan *dns.Msg) {
	t.Helper()
	ch := make(chan *dns.Msg, 1)
	if err := ns.SendRequest(context.Background(), types.NewRequest(utils.QueryMsg(name, dns.TypeA), ch), conn); err != nil {
		t.Fatal(err)
	}
	return conn.msgs[len(conn.msgs)-1], ch
}

// answer is the reply to a sent message, with the question spelled as
// given and one record under that spelling.
func answer(t *testing.T, sent *dns.Msg, spelled string) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	m.SetReply(sent)
	m.Question[0].Name = spelled
	rr, err := dns.NewRR(spelled + " 60 IN A 198.51.100.7")
	if err != nil {
		t.Fatal(err)
	}
	m.Answer = []dns.RR{rr}
	return m
}

func given(ch chan *dns.Msg) *dns.Msg {
	select {
	case m := <-ch:
		return m
	case <-time.After(100 * time.Millisecond):
		return nil
	}
}

// A name is sent in mixed case and asked for as it was written: the answer
// in the sent spelling is given back in the asked one. Once the nameserver
// has echoed a spelling, an answer in another is dropped and the request
// goes on waiting for the one spelled as it was sent.
func TestNamesAreSentInMixedCase(t *testing.T) {
	const asked = "portal.login.example.com."
	ns := newNameserver("127.0.0.1")
	conn := &sentConn{}

	sent, ch := ask(t, ns, conn, "portal.login.example.com")
	name := sent.Question[0].Name
	if !strings.EqualFold(name, asked) || !utils.MixedCase(name) {
		t.Fatalf("%q was sent for %q", name, asked)
	}
	ns.RequestResponse(answer(t, sent, name), time.Now())
	got := given(ch)
	if got == nil || got.Question[0].Name != asked || got.Answer[0].Header().Name != asked {
		t.Fatalf("the answer was given as %v", got)
	}

	// the nameserver echoes: another spelling is no answer of its own
	sent, ch = ask(t, ns, conn, "portal.login.example.com")
	ns.RequestResponse(answer(t, sent, asked), time.Now())
	if got := given(ch); got != nil {
		t.Fatalf("an answer in another spelling was taken from a nameserver that echoes: %v", got.Question)
	}
	ns.RequestResponse(answer(t, sent, sent.Question[0].Name), time.Now())
	if got := given(ch); got == nil || got.Question[0].Name != asked {
		t.Fatalf("the answer in the sent spelling was not given after one in another: %v", got)
	}

	// across many requests the spelling is not one and the same
	spellings := map[string]bool{}
	for range 16 {
		sent, _ := ask(t, ns, conn, "portal.login.example.com")
		spellings[sent.Question[0].Name] = true
		ns.xchgs.RemoveAll()
	}
	if len(spellings) < 8 {
		t.Errorf("16 requests were sent in %d spellings", len(spellings))
	}
}

// A nameserver that answers in its own spelling, and never in the one it
// was sent, is not taken to be down: its answers are given, in the letters
// that were asked with.
func TestANameserverThatDoesNotEcho(t *testing.T) {
	const asked = "portal.login.example.com."
	ns := newNameserver("127.0.0.1")
	conn := &sentConn{}

	for i := range 12 {
		sent, ch := ask(t, ns, conn, "portal.login.example.com")
		ns.RequestResponse(answer(t, sent, asked), time.Now())
		if got := given(ch); got == nil || got.Question[0].Name != asked || got.Answer[0].Header().Name != asked {
			t.Fatalf("answer %d of a nameserver that does not echo was given as %v", i+1, got)
		}
	}
}

// A name with no letters is spelled one way only. Its answer is taken, and
// does not make a nameserver that writes names its own way look like one
// that echoes.
func TestANameWithNoLettersShowsNothing(t *testing.T) {
	ns := newNameserver("127.0.0.1")
	conn := &sentConn{}

	sent, ch := ask(t, ns, conn, "7.100.51.198")
	ns.RequestResponse(answer(t, sent, sent.Question[0].Name), time.Now())
	if given(ch) == nil {
		t.Fatal("the answer for a name with no letters was dropped")
	}
	sent, ch = ask(t, ns, conn, "portal.login.example.com")
	ns.RequestResponse(answer(t, sent, "portal.login.example.com."), time.Now())
	if given(ch) == nil {
		t.Error("a name with no letters made the nameserver look like one that echoes")
	}
}
