package rpc

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestHealthPolicies(t *testing.T) {
	const threshold = 5 * time.Second

	tests := []struct {
		name   string
		policy healthPolicy
		reads  []int
		lived  time.Duration
		want   bool
	}{
		{"min lifetime, short and no reads", newMinLifetimePolicy(threshold), nil, time.Second, false},
		{"min lifetime, short with reads", newMinLifetimePolicy(threshold), []int{1, 100}, time.Second, false},
		{"min lifetime, exactly the threshold", newMinLifetimePolicy(threshold), nil, threshold, true},
		{"min lifetime, long and no reads", newMinLifetimePolicy(threshold), nil, time.Minute, true},
		{"any byte, short and no reads", newAnyBytePolicy(threshold), nil, time.Second, false},
		{"any byte, empty reads only", newAnyBytePolicy(threshold), []int{0, 0}, time.Second, false},
		{"any byte, one byte", newAnyBytePolicy(threshold), []int{0, 1}, 0, true},
		{"any byte, long and no reads", newAnyBytePolicy(threshold), nil, threshold, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, n := range tt.reads {
				tt.policy.observe(n)
			}

			assert.Equal(t, tt.want, tt.policy.healthy(tt.lived))
		})
	}
}

func TestDefaultHealthPolicy(t *testing.T) {
	p := newDefaultHealthPolicy()
	p.observe(1)

	assert.False(t, p.healthy(earlyDropThreshold-time.Nanosecond))
	assert.True(t, p.healthy(earlyDropThreshold))
}
