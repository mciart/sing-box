package group

import (
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/stretchr/testify/require"
)

func TestMedianDelay(t *testing.T) {
	t.Parallel()
	require.Equal(t, uint16(20), medianDelay([]uint16{10, 30, 20}))
	require.Equal(t, uint16(25), medianDelay([]uint16{10, 40}))
	require.Equal(t, uint16(7), medianDelay([]uint16{7}))
}

func TestJitterAndCompositeScore(t *testing.T) {
	t.Parallel()
	cfg := urlTestScoreConfig{window: 10, maxFailures: 2, maxLossRate: 0.2, recoveryConsecutive: 3}

	steady := &outboundScore{}
	for _, d := range []uint16{70, 70, 70, 70, 70} {
		steady.record(d, false, cfg)
	}
	require.Equal(t, uint16(70), steady.median())
	require.Equal(t, uint16(70), steady.compositeScore())

	jittery := &outboundScore{}
	for _, d := range []uint16{50, 150, 50, 150, 50} {
		jittery.record(d, false, cfg)
	}
	// P50 = 50, jitter = 100, loss = 0 => 50 + 2*100 = 250
	require.Equal(t, uint16(50), jittery.median())
	require.Equal(t, uint16(250), jittery.compositeScore())
	require.Less(t, steady.compositeScore(), jittery.compositeScore())

	// 1 failure out of 10 => loss_rate = 0.1 => +50ms penalty, still alive (< 0.2)
	withOneLoss := &outboundScore{}
	for i := 0; i < 9; i++ {
		withOneLoss.record(60, false, cfg)
	}
	alive, _, died, _ := withOneLoss.record(0, true, cfg)
	require.True(t, alive)
	require.False(t, died)
	require.Equal(t, uint16(110), withOneLoss.compositeScore())
}

func TestProbeFailureDoesNotDropLiveScore(t *testing.T) {
	t.Parallel()
	cfg := urlTestScoreConfig{window: 5, maxFailures: 2, maxLossRate: 0.2, recoveryConsecutive: 3}
	score := &outboundScore{}
	alive, median, died, _ := score.record(80, false, cfg)
	require.True(t, alive)
	require.Equal(t, uint16(80), median)
	require.False(t, died)

	alive, median, died, _ = score.record(0, true, cfg)
	require.True(t, alive)
	require.Equal(t, uint16(80), median)
	require.False(t, died)

	alive, _, died, reason := score.record(0, true, cfg)
	require.False(t, alive)
	require.True(t, died)
	require.Equal(t, "consecutive failures", reason)
}

func TestAlternatingLossKillsHalfDeadOutbound(t *testing.T) {
	t.Parallel()
	cfg := urlTestScoreConfig{window: 10, maxFailures: 2, maxLossRate: 0.2, recoveryConsecutive: 3}
	score := &outboundScore{}

	// ok, fail, ok, fail => never hits 2 consecutive failures, but 2/4 = 50% >= 20%
	alive, _, died, _ := score.record(50, false, cfg)
	require.True(t, alive)
	require.False(t, died)

	alive, _, died, _ = score.record(0, true, cfg)
	require.True(t, alive)
	require.False(t, died)

	alive, _, died, _ = score.record(50, false, cfg)
	require.True(t, alive)
	require.False(t, died)

	alive, _, died, reason := score.record(0, true, cfg)
	require.False(t, alive)
	require.True(t, died)
	require.Equal(t, "loss rate exceeded", reason)
	require.True(t, score.down)
}

func TestProbeFailureCanSwitchImmediately(t *testing.T) {
	t.Parallel()
	cfg := urlTestScoreConfig{window: 5, maxFailures: 1, maxLossRate: 0.2, recoveryConsecutive: 3}
	score := &outboundScore{}
	_, _, died, _ := score.record(40, false, cfg)
	require.False(t, died)
	alive, _, died, _ := score.record(0, true, cfg)
	require.False(t, alive)
	require.True(t, died)
}

func TestRecoveryHysteresisRequiresConsecutiveSuccessAndHealthyLossRate(t *testing.T) {
	t.Parallel()
	cfg := urlTestScoreConfig{window: 5, maxFailures: 2, maxLossRate: 0.25, recoveryConsecutive: 3}
	score := &outboundScore{}

	// 3 ok, then 2 fail => down (window: [ok, ok, ok, fail, fail])
	for i := 0; i < 3; i++ {
		score.record(50, false, cfg)
	}
	score.record(0, true, cfg)
	alive, _, died, _ := score.record(0, true, cfg)
	require.False(t, alive)
	require.True(t, died)

	// 1st ok: [ok, ok, fail, fail, ok] => consecutiveSuccesses=1, loss=2/5=0.4
	alive, _, _, _ = score.record(50, false, cfg)
	require.False(t, alive)
	require.True(t, score.down)
	require.True(t, score.recovering())

	// 2nd ok: [ok, fail, fail, ok, ok] => consecutiveSuccesses=2, loss=2/5=0.4
	alive, _, _, _ = score.record(50, false, cfg)
	require.False(t, alive)
	require.True(t, score.down)

	// 3rd ok: [fail, fail, ok, ok, ok] => consecutiveSuccesses=3, but loss=2/5=0.4 >= 0.25! Still down.
	alive, _, _, _ = score.record(50, false, cfg)
	require.False(t, alive)
	require.True(t, score.down)

	// 4th ok: [fail, ok, ok, ok, ok] => consecutiveSuccesses=4 >= 3 AND loss=1/5=0.2 < 0.25 => recovered!
	alive, _, _, reason := score.record(50, false, cfg)
	require.True(t, alive)
	require.False(t, score.down)
	require.Equal(t, "recovered", reason)
}

func TestFallbackHysteresisAndEmergencyRecovery(t *testing.T) {
	t.Parallel()
	// Primary down, backup alive -> selects backup
	order := []urlTestView{
		{tag: "de", down: true, recovering: true, median: 50, score: 50},
		{tag: "us", alive: true, median: 120, score: 120},
	}
	choice := chooseURLTest(urlTestModeFallback, order, "us", 100, 3, "", 0)
	require.Equal(t, "us", choice.selected)

	// Backup also dies while primary is recovering -> emergency switch to recovering primary
	order[1] = urlTestView{tag: "us", down: true}
	choice = chooseURLTest(urlTestModeFallback, order, "us", 100, 3, "", 0)
	require.Equal(t, "de", choice.selected)
	require.Equal(t, "fallback emergency recovery", choice.reason)

	// Primary fully recovers -> switches back from healthy backup
	order = []urlTestView{
		{tag: "de", alive: true, median: 200, score: 200},
		{tag: "us", alive: true, median: 50, score: 50},
	}
	choice = chooseURLTest(urlTestModeFallback, order, "us", 100, 3, "", 0)
	require.Equal(t, "de", choice.selected)
	require.Equal(t, "fallback priority", choice.reason)
}

func TestFallbackWaitsForConsecutiveFailures(t *testing.T) {
	t.Parallel()
	order := []urlTestView{
		{tag: "de"},
		{tag: "us", alive: true, median: 20, score: 20},
	}
	choice := chooseURLTest(urlTestModeFallback, order, "de", 100, 3, "", 0)
	require.Equal(t, "de", choice.selected)

	order[0].down = true
	choice = chooseURLTest(urlTestModeFallback, order, "de", 100, 3, "", 0)
	require.Equal(t, "us", choice.selected)

	order[0] = urlTestView{tag: "de", alive: true, median: 200, score: 200}
	choice = chooseURLTest(urlTestModeFallback, order, "us", 100, 3, "", 0)
	require.Equal(t, "de", choice.selected)
	require.Equal(t, "fallback priority", choice.reason)
}

func TestAutoRequiresConsecutiveBetterScore(t *testing.T) {
	t.Parallel()
	order := []urlTestView{
		{tag: "de", alive: true, median: 200, score: 200},
		{tag: "us", alive: true, median: 50, score: 50},
	}
	choice := chooseURLTest(urlTestModeAuto, order, "de", 100, 3, "", 0)
	require.Equal(t, "de", choice.selected)
	require.Equal(t, 1, choice.streak)

	choice = chooseURLTest(urlTestModeAuto, order, "de", 100, 3, choice.streakTag, choice.streak)
	require.Equal(t, "de", choice.selected)
	require.Equal(t, 2, choice.streak)

	choice = chooseURLTest(urlTestModeAuto, order, "de", 100, 3, choice.streakTag, choice.streak)
	require.Equal(t, "us", choice.selected)
	require.Equal(t, "better score", choice.reason)
	require.Zero(t, choice.streak)
}

func TestAutoIgnoresScoreInsideTolerance(t *testing.T) {
	t.Parallel()
	order := []urlTestView{
		{tag: "de", alive: true, median: 120, score: 120},
		{tag: "us", alive: true, median: 80, score: 80},
	}
	choice := chooseURLTest(urlTestModeAuto, order, "de", 100, 1, "", 0)
	require.Equal(t, "de", choice.selected)
	require.Zero(t, choice.streak)
}

func TestAutoSwitchesImmediatelyWhenCurrentFails(t *testing.T) {
	t.Parallel()
	order := []urlTestView{
		{tag: "de", down: true},
		{tag: "us", alive: true, median: 90, score: 90},
	}
	choice := chooseURLTest(urlTestModeAuto, order, "de", 100, 3, "us", 2)
	require.Equal(t, "us", choice.selected)
	require.Equal(t, "current outbound failed", choice.reason)
	require.Zero(t, choice.streak)
}

func TestWindowKeepsLatestSamples(t *testing.T) {
	t.Parallel()
	cfg := urlTestScoreConfig{window: 5, maxFailures: 2, maxLossRate: 0.2, recoveryConsecutive: 3}
	score := &outboundScore{}
	for _, delay := range []uint16{10, 20, 30, 40, 50, 60} {
		_, _, died, _ := score.record(delay, false, cfg)
		require.False(t, died)
	}
	require.Equal(t, []uint16{20, 30, 40, 50, 60}, score.okDelays())
	require.Equal(t, uint16(40), score.median())
}

func TestPassiveFailureTracker(t *testing.T) {
	t.Parallel()
	var tracker passiveFailureTracker
	base := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)

	// Repeated failures to the same target do not trigger
	require.False(t, tracker.record("us", "github.com", base, 5*time.Second, 2, 3*time.Second))
	require.False(t, tracker.record("us", "github.com", base.Add(1*time.Second), 5*time.Second, 2, 3*time.Second))

	// Second distinct target within 5s triggers fast probe
	require.True(t, tracker.record("us", "google.com", base.Add(2*time.Second), 5*time.Second, 2, 3*time.Second))

	// Inside 3s cooldown -> suppressed even with 2 distinct targets
	require.False(t, tracker.record("us", "a.com", base.Add(3*time.Second), 5*time.Second, 2, 3*time.Second))
	require.False(t, tracker.record("us", "b.com", base.Add(4*time.Second), 5*time.Second, 2, 3*time.Second))

	// After 3s cooldown (at +5s) -> triggers again
	require.True(t, tracker.record("us", "c.com", base.Add(5*time.Second), 5*time.Second, 2, 3*time.Second))

	// Old entry expires after 5s window
	require.False(t, tracker.record("us", "x.com", base.Add(10*time.Second), 5*time.Second, 2, 3*time.Second))
	require.False(t, tracker.record("us", "y.com", base.Add(16*time.Second), 5*time.Second, 2, 3*time.Second))
	require.True(t, tracker.record("us", "z.com", base.Add(17*time.Second), 5*time.Second, 2, 3*time.Second))

	// Switching outbound resets entries
	require.False(t, tracker.record("us", "m.com", base.Add(25*time.Second), 5*time.Second, 2, 3*time.Second))
	require.False(t, tracker.record("de", "n.com", base.Add(26*time.Second), 5*time.Second, 2, 3*time.Second))
	require.True(t, tracker.record("de", "o.com", base.Add(27*time.Second), 5*time.Second, 2, 3*time.Second))
}

func TestURLTestOptionsValidation(t *testing.T) {
	t.Parallel()
	_, err := NewURLTest(t.Context(), nil, nil, "urltest", option.URLTestOutboundOptions{
		Outbounds: []option.OutboundReference{{Tag: "de"}},
		Mode:      "sideways",
	})
	require.Error(t, err)

	_, err = NewURLTest(t.Context(), nil, nil, "urltest", option.URLTestOutboundOptions{
		Outbounds:   []option.OutboundReference{{Tag: "de"}},
		MaxLossRate: 1.5,
	})
	require.Error(t, err)

	_, err = NewURLTest(t.Context(), nil, nil, "urltest", option.URLTestOutboundOptions{
		Outbounds:         []option.OutboundReference{{Tag: "de"}},
		FastProbeCooldown: badoption.Duration(-time.Second),
	})
	require.Error(t, err)

	// Legacy "samples" maps to "window" when "window" is unset
	out, err := NewURLTest(t.Context(), nil, nil, "urltest", option.URLTestOutboundOptions{
		Outbounds: []option.OutboundReference{{Tag: "de"}},
		Samples:   7,
	})
	require.NoError(t, err)
	require.Equal(t, 7, out.(*URLTest).window)
}
