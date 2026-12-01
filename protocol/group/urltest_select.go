package group

import (
	"math"
	"slices"
	"time"
)

const (
	urlTestModeAuto                 = "auto"
	urlTestModeFallback             = "fallback"
	defaultURLTestWindow            = 10
	defaultURLTestMaxLossRate       = 0.2
	defaultURLTestConsecutive       = 3
	defaultURLTestRecoveryConsec    = 3
	defaultURLTestMaxFailures       = 2
	defaultURLTestFastProbeCooldown = 3 * time.Second
	defaultURLTestPassiveWindow     = 5 * time.Second
	defaultURLTestPassiveThreshold  = 2
	urlTestLossPenaltyMillis        = 500.0
	urlTestLossRateEpsilon          = 1e-9
)

type urlTestProbe struct {
	tag   string
	delay uint16
	err   error
}

type probeSample struct {
	ok    bool
	delay uint16
}

type urlTestScoreConfig struct {
	window              int
	maxFailures         int
	maxLossRate         float64
	recoveryConsecutive int
}

func (c urlTestScoreConfig) normalized() urlTestScoreConfig {
	if c.window <= 0 {
		c.window = defaultURLTestWindow
	}
	if c.maxFailures <= 0 {
		c.maxFailures = defaultURLTestMaxFailures
	}
	if c.maxLossRate <= 0 {
		c.maxLossRate = defaultURLTestMaxLossRate
	}
	if c.recoveryConsecutive <= 0 {
		c.recoveryConsecutive = defaultURLTestRecoveryConsec
	}
	return c
}

type outboundScore struct {
	window               []probeSample
	consecutiveFailures  int
	consecutiveSuccesses int
	alive                bool
	down                 bool

	pending        bool
	pendingAlive   bool
	pendingDied    bool
	pendingSuccess bool
	pendingMedian  uint16
}

func (s *outboundScore) record(delay uint16, failed bool, cfg urlTestScoreConfig) (alive bool, median uint16, died bool, reason string) {
	cfg = cfg.normalized()
	s.window = append(s.window, probeSample{ok: !failed, delay: delay})
	if len(s.window) > cfg.window {
		s.window = append([]probeSample(nil), s.window[len(s.window)-cfg.window:]...)
	}
	lossRate, failedCount := s.lossStats()
	lossExceeded := failedCount >= 2 && lossRate+urlTestLossRateEpsilon >= cfg.maxLossRate

	if failed {
		s.consecutiveFailures++
		s.consecutiveSuccesses = 0
		if s.consecutiveFailures >= cfg.maxFailures || lossExceeded {
			died = s.alive
			s.alive = false
			s.down = true
			if s.consecutiveFailures >= cfg.maxFailures {
				reason = "consecutive failures"
			} else {
				reason = "loss rate exceeded"
			}
			return false, 0, died, reason
		}
		if s.alive {
			return true, s.median(), false, ""
		}
		return false, 0, false, ""
	}

	s.consecutiveFailures = 0
	s.consecutiveSuccesses++
	if s.down {
		if s.consecutiveSuccesses >= cfg.recoveryConsecutive && !lossExceeded {
			s.down = false
			s.alive = true
			return true, s.median(), false, "recovered"
		}
		return false, s.median(), false, ""
	}
	if lossExceeded {
		died = s.alive
		s.alive = false
		s.down = true
		return false, 0, died, "loss rate exceeded"
	}
	s.alive = true
	return true, s.median(), false, ""
}

func (s *outboundScore) lossStats() (lossRate float64, failedCount int) {
	if len(s.window) == 0 {
		return 0, 0
	}
	for _, sample := range s.window {
		if !sample.ok {
			failedCount++
		}
	}
	return float64(failedCount) / float64(len(s.window)), failedCount
}

func (s *outboundScore) okDelays() []uint16 {
	if len(s.window) == 0 {
		return nil
	}
	delays := make([]uint16, 0, len(s.window))
	for _, sample := range s.window {
		if sample.ok {
			delays = append(delays, sample.delay)
		}
	}
	return delays
}

func (s *outboundScore) median() uint16 {
	return medianDelay(s.okDelays())
}

func (s *outboundScore) compositeScore() uint16 {
	delays := s.okDelays()
	if len(delays) == 0 {
		return 0
	}
	p50 := float64(medianDelay(delays))
	jitter := jitterDelay(delays)
	lossRate, _ := s.lossStats()
	score := math.Round(p50 + 2*jitter + lossRate*urlTestLossPenaltyMillis)
	if score < 0 {
		return 0
	}
	if score > math.MaxUint16 {
		return math.MaxUint16
	}
	return uint16(score)
}

func (s *outboundScore) recovering() bool {
	return s.down && s.consecutiveSuccesses > 0
}

func medianDelay(values []uint16) uint16 {
	if len(values) == 0 {
		return 0
	}
	sorted := append([]uint16(nil), values...)
	slices.Sort(sorted)
	mid := len(sorted) / 2
	if len(sorted)%2 == 1 {
		return sorted[mid]
	}
	return uint16((uint32(sorted[mid-1]) + uint32(sorted[mid])) / 2)
}

func jitterDelay(values []uint16) float64 {
	if len(values) < 2 {
		return 0
	}
	var sum float64
	for i := 1; i < len(values); i++ {
		diff := int(values[i]) - int(values[i-1])
		if diff < 0 {
			diff = -diff
		}
		sum += float64(diff)
	}
	return sum / float64(len(values)-1)
}

type urlTestView struct {
	tag        string
	alive      bool
	down       bool
	recovering bool
	median     uint16
	score      uint16
}

type urlTestChoice struct {
	selected  string
	reason    string
	streakTag string
	streak    int
}

func chooseURLTest(mode string, order []urlTestView, current string, tolerance uint16, consecutive int, streakTag string, streak int) urlTestChoice {
	if consecutive < 1 {
		consecutive = 1
	}
	findView := func(tag string) (urlTestView, bool) {
		for _, item := range order {
			if item.tag == tag {
				return item, true
			}
		}
		return urlTestView{}, false
	}
	bestByScore := func(match func(urlTestView) bool) (string, bool) {
		found := false
		var selected string
		var bestScore uint16
		for _, item := range order {
			if !match(item) {
				continue
			}
			if !found || item.score < bestScore {
				selected = item.tag
				bestScore = item.score
				found = true
			}
		}
		return selected, found
	}
	if len(order) == 0 {
		return urlTestChoice{}
	}
	currentView, hasCurrent := findView(current)

	if mode == urlTestModeFallback {
		for _, item := range order {
			if item.alive {
				reason := "fallback priority"
				if current == "" {
					reason = "initial selection"
				}
				if item.tag == current {
					reason = ""
				}
				return urlTestChoice{selected: item.tag, reason: reason}
			}
			if item.tag == current && !item.down {
				return urlTestChoice{selected: current}
			}
		}
		if hasCurrent && (!currentView.down || currentView.recovering) {
			return urlTestChoice{selected: current}
		}
		for _, item := range order {
			if item.recovering {
				return urlTestChoice{selected: item.tag, reason: "fallback emergency recovery"}
			}
		}
		if current != "" {
			return urlTestChoice{selected: current}
		}
		return urlTestChoice{selected: order[0].tag, reason: "initial selection"}
	}

	if current != "" && !currentView.down {
		if !currentView.alive {
			return urlTestChoice{selected: current}
		}
	} else {
		if tag, ok := bestByScore(func(item urlTestView) bool { return item.alive }); ok {
			reason := "initial selection"
			if current != "" {
				reason = "current outbound failed"
			}
			return urlTestChoice{selected: tag, reason: reason}
		}
		if !hasCurrent || !currentView.recovering {
			if tag, ok := bestByScore(func(item urlTestView) bool { return item.recovering }); ok {
				reason := "initial selection"
				if current != "" {
					reason = "current outbound failed"
				}
				return urlTestChoice{selected: tag, reason: reason}
			}
		}
		if current != "" {
			return urlTestChoice{selected: current}
		}
		return urlTestChoice{selected: order[0].tag, reason: "initial selection"}
	}

	found := false
	var challenger string
	var challengerScore uint16
	for _, item := range order {
		if !item.alive || item.tag == current {
			continue
		}
		if uint32(currentView.score) > uint32(item.score)+uint32(tolerance) {
			if !found || item.score < challengerScore {
				challenger = item.tag
				challengerScore = item.score
				found = true
			}
		}
	}
	if !found {
		return urlTestChoice{selected: current}
	}
	nextStreak := 1
	if streakTag == challenger {
		nextStreak = streak + 1
	}
	if nextStreak >= consecutive {
		return urlTestChoice{selected: challenger, reason: "better score"}
	}
	return urlTestChoice{selected: current, streakTag: challenger, streak: nextStreak}
}

type dialFailureEntry struct {
	target string
	at     time.Time
}

type passiveFailureTracker struct {
	tag           string
	entries       []dialFailureEntry
	lastTriggered time.Time
}

func (t *passiveFailureTracker) record(tag, target string, now time.Time, window time.Duration, threshold int, cooldown time.Duration) bool {
	if target == "" {
		return false
	}
	if window <= 0 {
		window = defaultURLTestPassiveWindow
	}
	if threshold <= 0 {
		threshold = defaultURLTestPassiveThreshold
	}
	if cooldown <= 0 {
		cooldown = defaultURLTestFastProbeCooldown
	}
	if t.tag != tag {
		t.tag = tag
		t.entries = nil
	}
	cutoff := now.Add(-window)
	kept := t.entries[:0]
	found := false
	for _, entry := range t.entries {
		if entry.at.Before(cutoff) {
			continue
		}
		if entry.target == target {
			entry.at = now
			found = true
		}
		kept = append(kept, entry)
	}
	if !found {
		kept = append(kept, dialFailureEntry{target: target, at: now})
	}
	t.entries = kept
	if len(t.entries) < threshold {
		return false
	}
	if !t.lastTriggered.IsZero() && now.Sub(t.lastTriggered) < cooldown {
		return false
	}
	t.lastTriggered = now
	t.entries = nil
	return true
}
