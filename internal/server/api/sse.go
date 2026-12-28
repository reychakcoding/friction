// SPDX-FileCopyrightText: 2026 The Struggle Tracker Authors
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

package api

import (
	"sync"
)

// SSEHub is a lightweight, non-blocking in-memory pub/sub hub streaming live
// heartbeat updates to open /u/{username} profile pages.
type SSEHub struct {
	mu   sync.RWMutex
	subs map[string]map[chan []byte]struct{}
}

// NewSSEHub initializes an empty pub/sub hub.
func NewSSEHub() *SSEHub {
	return &SSEHub{
		subs: make(map[string]map[chan []byte]struct{}),
	}
}

// Subscribe registers a buffered channel for username and returns a cleanup func.
func (h *SSEHub) Subscribe(username string) (<-chan []byte, func()) {
	ch := make(chan []byte, 8)
	h.mu.Lock()
	if h.subs[username] == nil {
		h.subs[username] = make(map[chan []byte]struct{})
	}
	h.subs[username][ch] = struct{}{}
	h.mu.Unlock()

	cancel := func() {
		h.mu.Lock()
		if set := h.subs[username]; set != nil {
			delete(set, ch)
			if len(set) == 0 {
				delete(h.subs, username)
			}
		}
		h.mu.Unlock()
		close(ch)
	}
	return ch, cancel
}

// Publish sends a JSON payload to all active subscribers for username without
// blocking slow clients.
func (h *SSEHub) Publish(username string, payload []byte) {
	h.mu.RLock()
	set := h.subs[username]
	if len(set) == 0 {
		h.mu.RUnlock()
		return
	}
	for ch := range set {
		select {
		case ch <- payload:
		default:
			// Drop stale tick for slow reader to guarantee bounded memory.
		}
	}
	h.mu.RUnlock()
}
