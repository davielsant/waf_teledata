package wafbehavior

import (
	"hash/fnv"
	"sync"
	"sync/atomic"
	"time"
)

// limiter is a sharded set of token buckets (capacity tokens, refilled at rate per second), with an
// optional block deadline per key. It is bounded: a full shard first forgets idle, unblocked keys;
// if that is not enough, a new key is not tracked (served) and counted, never an unbounded map.
//
// A shared limiter (Phase 10 stage 4, shared.go) also counts what other nodes report for the same
// key: their consumption lowers the tokens available here and their blocks apply here. That view
// is a local copy refreshed off the request path; nothing here waits on I/O.
type limiter struct {
	id             string
	capacity, rate float64
	maxPerShard    int
	shards         [32]shard
	untracked      uint64
	shared         bool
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
	used, rblock := l.remote(key, now)
	if now.Before(rblock) {
		return false, rblock
	}
	b := l.get(s, key, now)
	if b == nil {
		return true, time.Time{}
	}
	if now.Before(b.blockedUntil) {
		return false, b.blockedUntil
	}
	if b.tokens-used >= 1 {
		b.tokens--
		return true, time.Time{}
	}
	until := now.Add(time.Duration((1 - b.tokens + used) / l.rate * float64(time.Second)))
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
	if _, rblock := l.remote(key, now); now.Before(rblock) {
		return true, rblock
	}
	return false, time.Time{}
}

// block starts (or extends) a block of key until the given time.
func (l *limiter) block(key string, now, until time.Time) {
	s := l.shard(key)
	s.mu.Lock()
	defer s.mu.Unlock()
	if b := l.get(s, key, now); b != nil && until.After(b.blockedUntil) {
		b.blockedUntil = until
	}
}

// Limiters are process-wide, keyed by site, rule and parameters, so a configuration reload (a new
// bundle) keeps the counters and running blocks of unchanged rules.
var (
	limitersMu sync.Mutex
	limiters   = map[string]*limiter{}
)

// limiterFor returns the shared limiter id: its state is exchanged with the other nodes and kept
// across restarts when WAF_STATE_DIR is set (shared.go).
func limiterFor(id string, capacity, rate float64) *limiter {
	return registerLimiter(id, capacity, rate, true)
}

// localLimiterFor returns a limiter whose state stays in this process (scoring signals).
func localLimiterFor(id string, capacity, rate float64) *limiter {
	return registerLimiter(id, capacity, rate, false)
}

func registerLimiter(id string, capacity, rate float64, shared bool) *limiter {
	limitersMu.Lock()
	defer limitersMu.Unlock()
	if l, ok := limiters[id]; ok {
		return l
	}
	l := newLimiter(capacity, rate)
	l.id, l.shared = id, shared
	if shared {
		state.restore(l, time.Now())
	}
	limiters[id] = l
	return l
}

// remote returns what other nodes report for key: tokens they consumed (decayed to now at this
// limiter's refill rate) and their block deadline.
func (l *limiter) remote(key string, now time.Time) (float64, time.Time) {
	if !l.shared {
		return 0, time.Time{}
	}
	view := remoteView.Load()
	if view == nil {
		return 0, time.Time{}
	}
	e, ok := (*view)[l.id][key]
	if !ok {
		return 0, time.Time{}
	}
	used := e.Used - now.Sub(e.At).Seconds()*l.rate
	return max(0, used), e.BlockedUntil
}

var remoteView atomic.Pointer[map[string]map[string]remoteEntry]

// fail records one failure for key: the key is blocked for blockFor once its failures exhaust the
// bucket (capacity failures within the refill window). It reports whether this failure locked it.
func (l *limiter) fail(key string, now time.Time, blockFor time.Duration) (bool, time.Time) {
	s := l.shard(key)
	s.mu.Lock()
	defer s.mu.Unlock()
	used, rblock := l.remote(key, now)
	b := l.get(s, key, now)
	if b == nil || now.Before(b.blockedUntil) || now.Before(rblock) {
		return false, time.Time{}
	}
	b.tokens = max(0, b.tokens-1)
	if b.tokens-used < 1 {
		b.blockedUntil = now.Add(blockFor)
		b.tokens = l.capacity // a new window starts after the block
		return true, b.blockedUntil
	}
	return false, time.Time{}
}
