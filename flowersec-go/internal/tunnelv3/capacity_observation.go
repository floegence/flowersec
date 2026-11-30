//go:build flowersec_capacity

package tunnelv3

func (coordinator *Coordinator) CapacityObservation(channel string) (groups, active, pending int, done <-chan struct{}, unique bool) {
	for index := range coordinator.pairs {
		shard := &coordinator.pairs[index]
		shard.mu.Lock()
		defer shard.mu.Unlock()
	}
	for index := range coordinator.pairs {
		shard := &coordinator.pairs[index]
		groups += len(shard.groups)
		for key, generation := range shard.groups {
			if key.channelID == channel {
				if done != nil {
					return 0, 0, 0, nil, false
				}
				done = generation.done
			}
		}
	}
	coordinator.mu.Lock()
	defer coordinator.mu.Unlock()
	return groups, coordinator.activePairs, coordinator.pendingLegs, done, true
}
