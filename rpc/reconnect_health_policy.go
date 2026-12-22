package rpc

import (
	"sync/atomic"
	"time"
)

// healthPolicy decides whether a closed connection counts as healthy. One instance serves one connection.
type healthPolicy interface {
	// observe is called with the byte count of every read.
	observe(n int)
	// healthy is called once at Close with the connection's lifetime.
	healthy(lived time.Duration) bool
}

// minLifetimePolicy treats a connection as healthy only if it lived at least threshold, whatever was read.
type minLifetimePolicy struct {
	threshold time.Duration
}

func newMinLifetimePolicy(threshold time.Duration) healthPolicy {
	return minLifetimePolicy{threshold: threshold}
}

func (minLifetimePolicy) observe(int) {}

func (p minLifetimePolicy) healthy(lived time.Duration) bool {
	return lived >= p.threshold
}

// anyBytePolicy treats a connection as healthy once it read a byte, or lived at least threshold.
type anyBytePolicy struct {
	threshold time.Duration
	read      atomic.Bool
}

func newAnyBytePolicy(threshold time.Duration) healthPolicy {
	return &anyBytePolicy{threshold: threshold}
}

func (p *anyBytePolicy) observe(n int) {
	if n > 0 {
		p.read.Store(true)
	}
}

func (p *anyBytePolicy) healthy(lived time.Duration) bool {
	return p.read.Load() || lived >= p.threshold
}

func newDefaultHealthPolicy() healthPolicy {
	return newMinLifetimePolicy(earlyDropThreshold)
}
