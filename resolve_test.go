// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package resolve_test

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/owasp-amass/resolve"
	"github.com/owasp-amass/resolve/utils"
)

// The Go code the README shows is the bodies of the examples, in their
// order, so it compiles against the module as it is.
func TestReadmeExamples(t *testing.T) {
	src := read(t, "example_test.go")
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "example_test.go", src, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, d := range file.Decls {
		if f, ok := d.(*ast.FuncDecl); ok && strings.HasPrefix(f.Name.Name, "Example") {
			body := src[fset.Position(f.Body.Lbrace).Offset+1 : fset.Position(f.Body.Rbrace).Offset]
			want = append(want, strings.TrimSpace(strings.ReplaceAll(body, "\n\t", "\n")))
		}
	}

	var got []string
	for _, m := range regexp.MustCompile("(?s)```go\n(.*?)\n```").FindAllStringSubmatch(read(t, "README.md"), -1) {
		got = append(got, m[1])
	}
	if len(want) == 0 || len(got) != len(want) {
		t.Fatalf("the README shows %d blocks of Go, and there are %d examples", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("block %d of the README is not its example:\n%s\n\nthe example is:\n%s", i+1, got[i], want[i])
		}
	}
}

// read returns a file's text, with the line ends a checkout on Windows
// changes put back.
func read(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(data), "\r\n", "\n")
}

// A pool answers every question it is asked, and can be closed as soon as the
// last answer is in.
func TestNewServerPool(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	s := &dns.Server{PacketConn: pc, NotifyStartedFunc: func() { close(started) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(req)
			m.Answer = []dns.RR{&dns.A{A: net.ParseIP("192.0.2.1"), Hdr: dns.RR_Header{
				Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}}}
			_ = w.WriteMsg(m)
		})}
	go func() { _ = s.ActivateAndServe() }()
	<-started
	defer func() { _ = s.Shutdown() }()

	p := resolve.NewServerPool(time.Second, nil, pc.LocalAddr().String())
	defer func() {
		p.Stop()
		p.Conns.Close()
		p.Selector.Close()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	names := []string{"www.example.com", "www.example.net", "www.example.org"}
	ch := make(chan *dns.Msg, len(names))
	for _, name := range names {
		p.Query(ctx, utils.QueryMsg(name, dns.TypeA), ch)
	}
	for range names {
		select {
		case <-ctx.Done():
			t.Fatal("a question was never answered")
		case resp := <-ch:
			if rr := utils.AnswersByType(resp, dns.TypeA); len(rr) != 1 || rr[0].(*dns.A).A.String() != "192.0.2.1" {
				t.Errorf("%s was answered with %v", resp.Question[0].Name, rr)
			}
		}
	}
}
