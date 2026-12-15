package wafbehavior

import (
	"hash/fnv"
	"sync"
	"time"
)

// limiter is a sharded set of token buckets (capacity tokens, refilled at rate per second), with an
// optional block deadline per key. It is bounded: a full shard first forgets idle, unblocked keys;
// if that is not enough, a new key is not tracked (served) and counted, never an unbounded map.
type limiter struct {
	capacity, rate float64
	maxPerShard    int
	shards         [32]shard
	untracked      uint64
}

type shard struct {
	mu sync.Mutex
	m  map[string]*bucket
}

type bucket struct {
	tokens       float64
	last         time.Time
	blockedUntil time.Time
}

// MaxKeys bounds the keys of one limiter (all shards).
var MaxKeys = 200000

func newLimiter(capacity, rate float64) *limiter {
	l := &limiter{capacity: capacity, rate: rate, maxPerShard: max(1, MaxKeys/32)}
	for i := range l.shards {
		l.shards[i].m = map[string]*bucket{}
	}
	return l
}

func (l *limiter) shard(key string) *shard {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return &l.shards[h.Sum32()%uint32(len(l.shards))]
}

// get returns the bucket of key (refilled to now), creating it full. nil means "not tracked".
func (l *limiter) get(s *shard, key string, now time.Time) *bucket {
	b, ok := s.m[key]
	if !ok {
		if len(s.m) >= l.maxPerShard && !l.evict(s, now) {
			l.untracked++
			return nil
		}
		b = &bucket{tokens: l.capacity, last: now}
		s.m[key] = b
		return b
	}
	if el := now.Sub(b.last).Seconds(); el > 0 {
		b.tokens = min(l.capacity, b.tokens+el*l.rate)
		b.last = now
	}
	return b
}

// evict removes idle keys (bucket full again, not blocked); it reports whether room was made.
func (l *limiter) evict(s *shard, now time.Time) bool {
	full := l.capacity / l.rate
	removed := 0
	for k, b := range s.m {
		if now.After(b.blockedUntil) && now.Sub(b.last).Seconds() >= full {
			delete(s.m, k)
			removed++
		}
	}
	if removed > 0 {
		return true
	}
	for k, b := range s.m { // still full: forget one unblocked key
		if now.After(b.blockedUntil) {
			delete(s.m, k)
			return true
		}
	}
	return false
}

// take consumes one token. It reports whether the key may proceed and, when it may not, until when
// it stays refused (blockFor > 0 starts a block on exhaustion).
func (l *limiter) take(key string, now time.Time, blockFor time.Duration) (bool, time.Time) {
	s := l.shard(key)
	s.mu.Lock()
	defer s.mu.Unlock()
	b := l.get(s, key, now)
	if b == nil {
		return true, time.Time{}
	}
	if now.Before(b.blockedUntil) {
		return false, b.blockedUntil
	}
	if b.tokens >= 1 {
		b.tokens--
		return true, time.Time{}
	}
	until := now.Add(time.Duration((1 - b.tokens) / l.rate * float64(time.Second)))
	if blockFor > 0 {
		b.blockedUntil = now.Add(blockFor)
		until = b.blockedUntil
	}
	return false, until
}

// blocked reports whether key is inside a block.
func (l *limiter) blocked(key string, now time.Time) (bool, time.Time) {
	s := l.shard(key)
	s.mu.Lock()
	defer s.mu.Unlock()
	if b, ok := s.m[key]; ok && now.Before(b.blockedUntil) {
		return true, b.blockedUntil
	}
	return false, time.Time{}
}

// Limiters are process-wide, keyed by site, rule and parameters, so a configuration reload (a new
// bundle) keeps the counters and running blocks of unchanged rules.
var (
	limitersMu sync.Mutex
	limiters   = map[string]*limiter{}
)

func limiterFor(id string, capacity, rate float64) *limiter {
	limitersMu.Lock()
	defer limitersMu.Unlock()
	if l, ok := limiters[id]; ok {
		return l
	}
	l := newLimiter(capacity, rate)
	limiters[id] = l
	return l
}

// fail records one failure for key: the key is blocked for blockFor once its failures exhaust the
// bucket (capacity failures within the refill window). It reports whether this failure locked it.
func (l *limiter) fail(key string, now time.Time, blockFor time.Duration) (bool, time.Time) {
	s := l.shard(key)
	s.mu.Lock()
	defer s.mu.Unlock()
	b := l.get(s, key, now)
	if b == nil || now.Before(b.blockedUntil) {
		return false, time.Time{}
	}
	b.tokens = max(0, b.tokens-1)
	if b.tokens < 1 {
		b.blockedUntil = now.Add(blockFor)
		b.tokens = l.capacity // a new window starts after the block
		return true, b.blockedUntil
	}
	return false, time.Time{}
}
