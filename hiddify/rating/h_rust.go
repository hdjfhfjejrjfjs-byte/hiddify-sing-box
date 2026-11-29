package rating

import (
	"strconv"
	"sync"
	"time"

	"github.com/sagernet/sing-box/hiddify/rustffi"
)

type Score int

func (s Score) String() string {
	return strconv.Itoa(int(s))
}

const (
	Min Score = -10
	Max Score = 10
)

func Clamp(value int) Score {
	return Score(rustffi.RatingClamp(value))
}

func (s Score) Add(delta int) Score {
	return Score(rustffi.RatingAdd(int(s), delta))
}

func (s Score) Success() Score {
	return s.Add(1)
}

func (s Score) Failure() Score {
	return s.Add(-1)
}

func (s Score) Weight() float64 {
	return rustffi.RatingWeight(int(s))
}

func Sort[T any](items []T, score func(T) Score) []T {
	if len(items) == 0 {
		return nil
	}
	scores := make([]int32, len(items))
	for i, item := range items {
		scores[i] = int32(score(item))
	}
	idx := rustffi.RatingSortIndices(scores)
	sorted := make([]T, len(items))
	for i, j := range idx {
		sorted[i] = items[j]
	}
	return sorted
}

func Order[T any](items []T, score func(T) Score) []T {
	if len(items) == 0 {
		return []T{}
	}
	scores := make([]int32, len(items))
	for i, item := range items {
		scores[i] = int32(score(item))
	}
	idx := rustffi.RatingOrderIndices(scores)
	ordered := make([]T, len(items))
	for i, j := range idx {
		ordered[i] = items[j]
	}
	return ordered
}

func Pick[T any](items []T, score func(T) Score) (T, bool) {
	var zero T
	if len(items) == 0 {
		return zero, false
	}
	return Order(items, score)[0], true
}

type Policy struct {
	FailureGap   time.Duration
	RecentWindow time.Duration
	RecentFloor  Score
}

type Record struct {
	Score       Score     `json:"score"`
	LastSuccess time.Time `json:"last_success,omitzero"`
	LastFailure time.Time `json:"last_penalty,omitzero"`
}

func (r *Record) Success(now time.Time) {
	r.Score = r.Score.Success()
	r.LastSuccess = now
}

func (r *Record) Failure(now time.Time, policy Policy) bool {
	if policy.FailureGap > 0 && !r.LastFailure.IsZero() && now.Sub(r.LastFailure) < policy.FailureGap {
		return false
	}
	r.LastFailure = now
	r.Score = r.Score.Failure()
	if policy.RecentWindow > 0 && !r.LastSuccess.IsZero() && now.Sub(r.LastSuccess) <= policy.RecentWindow {
		r.Score = max(r.Score, policy.RecentFloor)
	}
	return true
}

type Table[K comparable] struct {
	access sync.Mutex
	scores map[K]Score
}

func (t *Table[K]) Score(key K) Score {
	t.access.Lock()
	defer t.access.Unlock()
	return t.scores[key]
}

func (t *Table[K]) Add(key K, delta int) Score {
	t.access.Lock()
	defer t.access.Unlock()
	if t.scores == nil {
		t.scores = make(map[K]Score)
	}
	score := t.scores[key].Add(delta)
	t.scores[key] = score
	return score
}

func (t *Table[K]) Settle(winner K, failed []K) {
	t.access.Lock()
	defer t.access.Unlock()
	if t.scores == nil {
		t.scores = make(map[K]Score)
	}
	t.scores[winner] = t.scores[winner].Success()
	for _, key := range failed {
		if key != winner {
			t.scores[key] = t.scores[key].Failure()
		}
	}
}

func (t *Table[K]) Sort(keys []K) []K {
	t.access.Lock()
	defer t.access.Unlock()
	return Sort(keys, func(key K) Score { return t.scores[key] })
}

func (t *Table[K]) Order(keys []K) []K {
	t.access.Lock()
	defer t.access.Unlock()
	return Order(keys, func(key K) Score { return t.scores[key] })
}

func (t *Table[K]) Reset() {
	t.access.Lock()
	defer t.access.Unlock()
	clear(t.scores)
}
