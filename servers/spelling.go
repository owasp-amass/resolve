// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package servers

import "sync"

// maxUnechoed is how many answers in a row a nameserver that has echoed
// the sent spelling may give in another before it is taken to have stopped
// echoing.
const maxUnechoed = 8

// spelling is what a nameserver has shown of how it answers a name sent in
// mixed case (utils.MixCase). Most answer in the spelling they were sent;
// some answer in their own, and an answer of theirs is no forgery.
//
// A nameserver that has not yet echoed a spelling is taken at its word in
// any spelling, as every nameserver was before names were sent in mixed
// case. Once it has echoed one, an answer in another spelling is dropped:
// the request goes on waiting for the one that is spelled as it was sent.
// Should such a nameserver give maxUnechoed answers in a row in another
// spelling, it has changed how it answers, and is taken at its word again.
// Each of those answers already had the request's ID, name, type, class,
// address and port, so being wrong about them costs no more than a forgery
// cost before.
type spelling struct {
	sync.Mutex
	echoed   bool
	unechoed int
}

// takes reports whether an answer is taken, given whether its name is
// spelled as the request's was sent (exact), and whether that spelling had
// both small letters and capitals (mixed). A name with no letters, or one
// that happened to be sent all in one case, comes back as it was sent from
// any nameserver: it is taken, and shows nothing of how the nameserver
// answers.
func (s *spelling) takes(exact, mixed bool) bool {
	s.Lock()
	defer s.Unlock()

	if exact {
		if mixed {
			s.echoed, s.unechoed = true, 0
		}
		return true
	}
	if !s.echoed {
		return true
	}
	if s.unechoed++; s.unechoed >= maxUnechoed {
		s.echoed, s.unechoed = false, 0
	}
	return false
}
