// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package selectors

import (
	"time"

	"github.com/owasp-amass/resolve/types"
	"github.com/owasp-amass/resolve/utils"
)

func NewSingle(timeout time.Duration, serv types.Nameserver) *single {
	r := &single{
		done:    make(chan struct{}, 1),
		timeout: timeout,
		server:  serv,
	}

	go r.timeouts()
	return r
}

func (r *single) Get(fqdn string) (types.Nameserver, error)    { return r.server, nil }
func (r *single) Lookup(addr string) (types.Nameserver, error) { return r.server, nil }
func (r *single) All() []types.Nameserver                      { return []types.Nameserver{r.server} }

// Close stops the expiry and closes the nameserver, which stays set: a query
// or an answer that is on its way may still use it.
func (r *single) Close() {
	close(r.done)
	r.server.Close()
}

func (r *single) timeouts() {
	every := utils.ExpiryInterval(r.timeout)
	t := time.NewTimer(every)
	defer t.Stop()

	for {
		select {
		case <-r.done:
			return
		case <-t.C:
		}

		utils.ExpireRequests(r.server, r.timeout)

		t.Reset(every)
	}
}
