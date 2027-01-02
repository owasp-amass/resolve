// Copyright © by Jeff Foley 2017-2027. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package servers

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/owasp-amass/resolve/types"
	"github.com/owasp-amass/resolve/utils"
)

func NewXchgMgr() *xchgMgr {
	return &xchgMgr{xchgs: make(map[string]types.Request), sent: make(map[string]string)}
}

func xchgKey(id uint16, name string) string {
	return fmt.Sprintf("%d:%s", id, strings.ToLower(utils.RemoveLastDot(name)))
}

func (r *xchgMgr) Add(req types.Request) error {
	r.Lock()
	defer r.Unlock()

	msg := req.Message()
	key := xchgKey(msg.Id, msg.Question[0].Name)
	if _, found := r.xchgs[key]; found {
		return fmt.Errorf("key %s is already in use", key)
	}
	r.xchgs[key] = req
	return nil
}

// AddSent is Add for a request whose name was sent in the spelling sent
// (utils.MixCase), which its answer is expected to come back in.
func (r *xchgMgr) AddSent(req types.Request, sent string) error {
	if err := r.Add(req); err != nil {
		return err
	}

	r.Lock()
	defer r.Unlock()

	msg := req.Message()
	r.sent[xchgKey(msg.Id, msg.Question[0].Name)] = sent
	return nil
}

func (r *xchgMgr) Modify(id uint16, name string, callback func(req types.Request)) error {
	r.Lock()
	defer r.Unlock()

	key := xchgKey(id, name)
	if req, found := r.xchgs[key]; found {
		callback(req)
		return nil
	}
	return errors.New("failed to modify the request")
}

func (r *xchgMgr) Remove(id uint16, name string) (types.Request, bool) {
	r.Lock()
	defer r.Unlock()

	key := xchgKey(id, name)
	if _, found := r.xchgs[key]; found {
		if reqs := r.Delete([]string{key}); len(reqs) > 0 {
			return reqs[0], true
		}
	}
	return nil, false
}

// RemoveAnswered removes and returns the request resp answers
// (utils.Answers), with the spelling its name was sent in. A request that
// only shares resp's ID and name stays: a message that does not answer it
// must not use it up.
//
// takes is asked whether the answer is taken, given whether its name is
// spelled as the request's was sent (exact) and whether that spelling was
// one a nameserver does not arrive at by itself (mixed): a nameserver that
// answers in the sent spelling is held to it. With no takes every answer
// is taken.
func (r *xchgMgr) RemoveAnswered(resp *dns.Msg, takes func(exact, mixed bool) bool) (types.Request, string, bool) {
	if resp == nil || len(resp.Question) == 0 {
		return nil, "", false
	}

	r.Lock()
	defer r.Unlock()

	key := xchgKey(resp.Id, resp.Question[0].Name)
	req, found := r.xchgs[key]
	if !found || req == nil || !utils.Answers(req.Message(), resp) {
		return nil, "", false
	}
	sent, kept := r.sent[key]
	if !kept {
		sent = req.Message().Question[0].Name
	} else if takes != nil && !takes(resp.Question[0].Name == sent, utils.MixedCase(sent)) {
		return nil, "", false
	}
	if reqs := r.Delete([]string{key}); len(reqs) > 0 {
		return reqs[0], sent, true
	}
	return nil, "", false
}

func (r *xchgMgr) RemoveExpired(timeout time.Duration) []types.Request {
	r.Lock()
	defer r.Unlock()

	var keys []string
	for key, req := range r.xchgs {
		if sent := req.SentAt(); !sent.IsZero() && time.Since(sent) > timeout {
			keys = append(keys, key)
		}
	}
	return r.Delete(keys)
}

func (r *xchgMgr) RemoveAll() []types.Request {
	r.Lock()
	defer r.Unlock()

	var keys []string
	for key := range r.xchgs {
		keys = append(keys, key)
	}
	return r.Delete(keys)
}

func (r *xchgMgr) Delete(keys []string) []types.Request {
	var removed []types.Request

	for _, k := range keys {
		if req, found := r.xchgs[k]; found {
			removed = append(removed, req)
			r.xchgs[k] = nil
			delete(r.xchgs, k)
			delete(r.sent, k)
		}
	}
	return removed
}
