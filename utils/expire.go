// Copyright © by Jeff Foley 2017-2027. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package utils

import (
	"time"

	"github.com/owasp-amass/resolve/types"
)

// ExpireRequests ends each of the nameserver's queries that has waited longer
// than timeout for a response, so its sender stops waiting.
func ExpireRequests(ns types.Nameserver, timeout time.Duration) {
	for _, req := range ns.XchgManager().RemoveExpired(timeout) {
		go func(req types.Request) {
			req.NoResponse()
			req.Release()
		}(req)
	}
}

// ExpiryInterval is how often to look for queries that have waited longer
// than timeout: four times in a timeout, and never more often than once a
// millisecond. A query is then given up on within a quarter more than its
// timeout. Looking once a timeout, a query that had just missed one look
// waited for the next, which is twice its timeout.
func ExpiryInterval(timeout time.Duration) time.Duration {
	return max(timeout/4, time.Millisecond)
}
