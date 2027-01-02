// Copyright © by Jeff Foley 2017-2027. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package utils

import (
	"testing"
	"time"
)

func TestExpiryInterval(t *testing.T) {
	for timeout, want := range map[time.Duration]time.Duration{
		time.Second:            250 * time.Millisecond,
		250 * time.Millisecond: 62500 * time.Microsecond,
		2 * time.Millisecond:   time.Millisecond,
		0:                      time.Millisecond,
		-time.Second:           time.Millisecond,
	} {
		if got := ExpiryInterval(timeout); got != want {
			t.Errorf("ExpiryInterval(%v) = %v, want %v", timeout, got, want)
		}
	}
}
