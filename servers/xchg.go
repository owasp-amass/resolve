// Copyright © by Jeff Foley 2017-2026. All rights reserved.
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
	return &xchgMgr{xchgs: make(map[string]types.Request)}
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
// (utils.Answers). A request that only shares resp's ID and name stays: a
// message that does not answer it must not use it up.
func (r *xchgMgr) RemoveAnswered(resp *dns.Msg) (types.Request, bool) {
	if resp == nil || len(resp.Question) == 0 {
		return nil, false
	}

	r.Lock()
	defer r.Unlock()

	key := xchgKey(resp.Id, resp.Question[0].Name)
	req, found := r.xchgs[key]
	if !found || req == nil || !utils.Answers(req.Message(), resp) {
		return nil, false
	}
	if reqs := r.Delete([]string{key}); len(reqs) > 0 {
		return reqs[0], true
	}
	return nil, false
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
		}
	}
	return removed
}
