package sessionv3

import (
	"math"
	"time"

	"github.com/floegence/flowersec/flowersec-go/v7/internal/protocolv3"
)

type streamBudgetWatch struct {
	ready   chan struct{}
	minimum uint64
	setup   time.Duration
	samples [30]uint64
	second  int64
	total   uint64
	start   time.Time
}

func WatchStreamBudget(session Session, minimum uint64, setup time.Duration) <-chan struct{} {
	engine, ok := session.(*engineSession)
	if !ok {
		return nil
	}
	engine.openMu.Lock()
	defer engine.openMu.Unlock()
	ready := make(chan struct{})
	engine.rotation = &streamBudgetWatch{minimum: minimum, setup: setup, ready: ready, start: time.Now()}
	engine.updateStreamBudgetLocked(false)
	return ready
}

func CanAllocateStream(session Session) bool {
	engine, ok := session.(*engineSession)
	if !ok {
		return false
	}
	engine.openMu.Lock()
	defer engine.openMu.Unlock()
	return !engine.goingAway && engine.ctx.Err() == nil && engine.nextID <= protocolv3.MaxLogicalStreamID(engine.role)
}

func (engine *engineSession) updateStreamBudgetLocked(allocated bool) {
	watch := engine.rotation
	if watch == nil {
		return
	}
	second := int64(time.Since(watch.start) / time.Second)
	for offset := max(watch.second+1, second-29); offset <= second; offset++ {
		index := offset % 30
		watch.total -= watch.samples[index]
		watch.samples[index] = 0
	}
	watch.second = second
	if allocated {
		watch.samples[second%30]++
		watch.total++
	}
	rate := max(float64(watch.samples[second%30]), float64(watch.total)/30)
	lead := max(float64(watch.minimum), math.Ceil(2*rate*watch.setup.Seconds()))
	limit := protocolv3.MaxLogicalStreamID(engine.role)
	if engine.goingAway || engine.nextID > limit || float64((limit-engine.nextID)/2+1) <= lead {
		close(watch.ready)
		engine.rotation = nil
	}
}
