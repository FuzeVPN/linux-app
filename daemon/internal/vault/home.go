// SPDX-License-Identifier: MPL-2.0

package vault

import (
	"sync"
	"time"
)

// homeTimeout bounds the read of a home directory. Callers may hold the
// engine lock, and a home directory may lie on a network file system that no
// longer answers.
var homeTimeout = 2 * time.Second

// homeProbe reads home directory marks one at a time. A read that does not
// return within homeTimeout is given up: until it returns, every other read
// fails at once, so a file system that hangs costs one timeout, not one per
// record access.
type homeProbe struct {
	stat func(path string) (homeMark, bool)

	mu    sync.Mutex
	stuck chan struct{}
}

func (p *homeProbe) mark(path string) (homeMark, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stuck != nil {
		select {
		case <-p.stuck:
			p.stuck = nil
		default:
			return homeMark{}, false
		}
	}
	type answer struct {
		mark homeMark
		ok   bool
	}
	result := make(chan answer, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		mark, ok := p.stat(path)
		result <- answer{mark, ok}
	}()
	timer := time.NewTimer(homeTimeout)
	defer timer.Stop()
	select {
	case a := <-result:
		return a.mark, a.ok
	case <-timer.C:
		p.stuck = done
		return homeMark{}, false
	}
}
