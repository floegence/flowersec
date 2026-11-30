package admissionv3

import "sync"

type DirectCapacity struct {
	mu                           sync.Mutex
	sessions, handshakes         int
	sessionLimit, handshakeLimit int
}

func NewDirectCapacity(sessions, handshakes int) *DirectCapacity {
	return &DirectCapacity{sessionLimit: sessions, handshakeLimit: handshakes}
}

func (capacity *DirectCapacity) Acquire() (finishHandshake, finishSession func(), ok bool) {
	capacity.mu.Lock()
	defer capacity.mu.Unlock()
	if (capacity.sessionLimit > 0 && capacity.sessions >= capacity.sessionLimit) || capacity.handshakes >= capacity.handshakeLimit {
		return nil, nil, false
	}
	capacity.sessions++
	capacity.handshakes++
	finishHandshake = sync.OnceFunc(func() {
		capacity.mu.Lock()
		capacity.handshakes--
		capacity.mu.Unlock()
	})
	finishSession = sync.OnceFunc(func() {
		finishHandshake()
		capacity.mu.Lock()
		capacity.sessions--
		capacity.mu.Unlock()
	})
	return finishHandshake, finishSession, true
}
