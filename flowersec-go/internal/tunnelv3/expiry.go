package tunnelv3

import (
	"container/heap"
	"sync"
	"time"
)

type replayShard struct {
	mu          sync.Mutex
	used        map[string]time.Time
	expirations credentialExpirations
}

func (shard *replayShard) consume(id string, expiry time.Time, clock func() time.Time) bool {
	shard.mu.Lock()
	defer shard.mu.Unlock()
	now := clock()
	for removed := 0; removed < 32 && len(shard.expirations) > 0 && !shard.expirations[0].at.After(now); removed++ {
		expired := heap.Pop(&shard.expirations).(credentialExpiry)
		if shard.used[expired.id].Equal(expired.at) {
			delete(shard.used, expired.id)
		}
	}
	if shard.used[id].After(now) {
		return false
	}
	if shard.used == nil {
		shard.used = make(map[string]time.Time)
	}
	shard.used[id] = expiry
	heap.Push(&shard.expirations, credentialExpiry{id, expiry})
	return true
}

type credentialExpiry struct {
	id string
	at time.Time
}

type credentialExpirations []credentialExpiry

func (entries credentialExpirations) Len() int { return len(entries) }
func (entries credentialExpirations) Less(left, right int) bool {
	return entries[left].at.Before(entries[right].at)
}
func (entries credentialExpirations) Swap(left, right int) {
	entries[left], entries[right] = entries[right], entries[left]
}
func (entries *credentialExpirations) Push(entry any) {
	*entries = append(*entries, entry.(credentialExpiry))
}
func (entries *credentialExpirations) Pop() any {
	last := len(*entries) - 1
	entry := (*entries)[last]
	(*entries)[last] = credentialExpiry{}
	*entries = (*entries)[:last]
	return entry
}
