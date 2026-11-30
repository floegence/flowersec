package tunnelv3

import "time"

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
