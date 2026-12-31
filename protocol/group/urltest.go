package group

import (
	"context"
	"errors"
	"io"
	"maps"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/batch"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
)

func RegisterURLTest(registry *outbound.Registry) {
	outbound.Register[option.URLTestOutboundOptions](registry, C.TypeURLTest, NewURLTest)
}

var (
	_ adapter.OutboundGroup           = (*URLTest)(nil)
	_ adapter.InterfaceUpdateListener = (*URLTest)(nil)
	_ adapter.Referrer                = (*URLTest)(nil)
	_ adapter.DialFailureReporter     = (*URLTest)(nil)
)

type URLTest struct {
	outbound.Adapter
	ctx                          context.Context
	outbound                     adapter.OutboundManager
	logger                       log.ContextLogger
	tags                         []string
	link                         string
	interval                     time.Duration
	mode                         string
	tolerance                    uint16
	window                       int
	maxLossRate                  float64
	consecutive                  int
	recoveryConsecutive          int
	maxFailures                  int
	fastProbeCooldown            time.Duration
	idleTimeout                  time.Duration
	group                        *URLTestGroup
	checkAccess                  sync.Mutex
	interruptExternalConnections bool
}

func NewURLTest(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.URLTestOutboundOptions) (adapter.Outbound, error) {
	mode := options.Mode
	if mode == "" {
		mode = urlTestModeAuto
	}
	switch mode {
	case urlTestModeAuto, urlTestModeFallback:
	default:
		return nil, E.New("unknown urltest mode: ", mode)
	}
	if options.MaxLossRate < 0 || options.MaxLossRate > 1 {
		return nil, E.New("max_loss_rate must be between 0 and 1")
	}
	maxLossRate := options.MaxLossRate
	if maxLossRate == 0 {
		maxLossRate = defaultURLTestMaxLossRate
	}
	window := options.Window
	if window <= 0 {
		window = options.Samples
	}
	if window <= 0 {
		window = defaultURLTestWindow
	}
	consecutive := options.Consecutive
	if consecutive <= 0 {
		consecutive = defaultURLTestConsecutive
	}
	recoveryConsecutive := options.RecoveryConsecutive
	if recoveryConsecutive <= 0 {
		recoveryConsecutive = defaultURLTestRecoveryConsec
	}
	maxFailures := options.MaxFailures
	if maxFailures <= 0 {
		maxFailures = defaultURLTestMaxFailures
	}
	fastProbeCooldown := time.Duration(options.FastProbeCooldown)
	if fastProbeCooldown < 0 {
		return nil, E.New("fast_probe_cooldown must be non-negative")
	}
	if fastProbeCooldown == 0 {
		fastProbeCooldown = defaultURLTestFastProbeCooldown
	}
	outbound := &URLTest{
		Adapter:                      outbound.NewAdapter(C.TypeURLTest, tag, []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, options.Outbounds),
		ctx:                          ctx,
		outbound:                     service.FromContext[adapter.OutboundManager](ctx),
		logger:                       logger,
		tags:                         options.Outbounds,
		link:                         options.URL,
		interval:                     time.Duration(options.Interval),
		mode:                         mode,
		tolerance:                    options.Tolerance,
		window:                       window,
		maxLossRate:                  maxLossRate,
		consecutive:                  consecutive,
		recoveryConsecutive:          recoveryConsecutive,
		maxFailures:                  maxFailures,
		fastProbeCooldown:            fastProbeCooldown,
		idleTimeout:                  time.Duration(options.IdleTimeout),
		interruptExternalConnections: options.InterruptExistConnections,
	}
	if len(outbound.tags) == 0 {
		return nil, E.New("missing tags")
	}
	tagSet := make(map[string]struct{}, len(outbound.tags))
	for _, tag := range outbound.tags {
		_, loaded := tagSet[tag]
		if loaded {
			return nil, E.New("duplicate tag: ", tag)
		}
		tagSet[tag] = struct{}{}
	}
	return outbound, nil
}

func (s *URLTest) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateStart:
		outbounds := make([]adapter.Outbound, 0, len(s.tags))
		for i, tag := range s.tags {
			detour, loaded := s.outbound.Outbound(tag)
			if !loaded {
				return E.New("outbound ", i, " not found: ", tag)
			}
			outbounds = append(outbounds, detour)
		}
		group, err := NewURLTestGroup(s.ctx, s.outbound, s.logger, outbounds, urlTestOptions{
			link:                         s.link,
			interval:                     s.interval,
			mode:                         s.mode,
			tolerance:                    s.tolerance,
			window:                       s.window,
			maxLossRate:                  s.maxLossRate,
			consecutive:                  s.consecutive,
			recoveryConsecutive:          s.recoveryConsecutive,
			maxFailures:                  s.maxFailures,
			fastProbeCooldown:            s.fastProbeCooldown,
			idleTimeout:                  s.idleTimeout,
			interruptExternalConnections: s.interruptExternalConnections,
		})
		if err != nil {
			return err
		}
		s.group = group
	case adapter.StartStateStarted:
		s.group.PostStart()
		scope.Add(s.group.Close)
	}
	return nil
}

func (s *URLTest) All() []string {
	return s.tags
}

func (s *URLTest) Selected(network string) adapter.Outbound {
	return s.group.snapshotSelected()
}

func (s *URLTest) AttachConnection(closer io.Closer) func() {
	s.group.Touch()
	return s.group.interruptGroup.Add(closer, true)
}

func (s *URLTest) References() ([]string, []string) {
	group := s.group
	if group == nil {
		return nil, nil
	}
	selected := group.snapshotSelected()
	if selected == nil {
		return nil, nil
	}
	return []string{selected.Tag()}, nil
}

func (s *URLTest) URLTest(ctx context.Context) (map[string]uint16, error) {
	return s.group.URLTest(ctx)
}

func (s *URLTest) CheckOutbounds() {
	s.group.CheckOutbounds(s.ctx, true)
}

func (s *URLTest) PerformUpdateCheck() {
	s.group.performUpdateCheck()
}

func (s *URLTest) InterfaceUpdated(ctx context.Context) {
	group := s.group
	if group == nil || !group.started.Load() {
		return
	}
	if group.pause.IsDevicePaused() || group.pause.IsNetworkPaused() {
		return
	}
	go func() {
		s.checkAccess.Lock()
		defer s.checkAccess.Unlock()
		if ctx.Err() != nil {
			return
		}
		group.CheckOutbounds(ctx, true)
	}()
}

func (s *URLTest) ReportDialFailure(outboundTag string, destination M.Socksaddr, err error) {
	group := s.group
	if group == nil {
		return
	}
	group.RecordDialFailure(outboundTag, destination, err)
}

func (s *URLTest) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	s.group.Touch()
	outbound := s.group.snapshotSelected()
	if outbound == nil {
		return nil, E.New("missing supported outbound")
	}
	conn, err := outbound.DialContext(ctx, network, destination)
	if err != nil {
		s.logger.ErrorContext(ctx, err)
		if !errors.Is(ctx.Err(), context.Canceled) {
			s.group.RecordDialFailure(outbound.Tag(), destination, err)
		}
		return nil, err
	}
	return s.group.interruptGroup.NewConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil
}

func (s *URLTest) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	s.group.Touch()
	outbound := s.group.snapshotSelected()
	if outbound == nil {
		return nil, E.New("missing supported outbound")
	}
	conn, err := outbound.ListenPacket(ctx, destination)
	if err != nil {
		s.logger.ErrorContext(ctx, err)
		if !errors.Is(ctx.Err(), context.Canceled) {
			s.group.RecordDialFailure(outbound.Tag(), destination, err)
		}
		return nil, err
	}
	return s.group.interruptGroup.NewPacketConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil
}

type URLTestGroup struct {
	ctx                          context.Context
	outbound                     adapter.OutboundManager
	pause                        pause.Manager
	pauseCallback                *list.Element[pause.Callback]
	logger                       log.Logger
	outbounds                    []adapter.Outbound
	link                         string
	interval                     time.Duration
	mode                         string
	tolerance                    uint16
	window                       int
	maxLossRate                  float64
	consecutive                  int
	recoveryConsecutive          int
	maxFailures                  int
	fastProbeCooldown            time.Duration
	idleTimeout                  time.Duration
	history                      *urltest.HistoryStorage
	checking                     atomic.Bool
	selected                     adapter.Outbound
	scores                       map[string]*outboundScore
	streakTag                    string
	streak                       int
	passiveTracker               passiveFailureTracker
	interruptGroup               *interrupt.Group
	interruptExternalConnections bool
	access                       sync.Mutex
	updateAccess                 sync.Mutex
	ticker                       *time.Ticker
	close                        chan struct{}
	closed                       bool
	started                      atomic.Bool
	lastActive                   common.TypedValue[time.Time]
}

type urlTestOptions struct {
	link                         string
	interval                     time.Duration
	mode                         string
	tolerance                    uint16
	window                       int
	maxLossRate                  float64
	consecutive                  int
	recoveryConsecutive          int
	maxFailures                  int
	fastProbeCooldown            time.Duration
	idleTimeout                  time.Duration
	interruptExternalConnections bool
}

func NewURLTestGroup(ctx context.Context, outboundManager adapter.OutboundManager, logger log.Logger, outbounds []adapter.Outbound, options urlTestOptions) (*URLTestGroup, error) {
	if options.interval == 0 {
		options.interval = C.DefaultURLTestInterval
	}
	if options.tolerance == 0 {
		options.tolerance = 50
	}
	if options.idleTimeout == 0 {
		options.idleTimeout = C.DefaultURLTestIdleTimeout
	}
	if options.interval > options.idleTimeout {
		return nil, E.New("interval must be less or equal than idle_timeout")
	}
	if options.mode == "" {
		options.mode = urlTestModeAuto
	}
	if options.window <= 0 {
		options.window = defaultURLTestWindow
	}
	if options.maxLossRate <= 0 {
		options.maxLossRate = defaultURLTestMaxLossRate
	}
	if options.consecutive <= 0 {
		options.consecutive = defaultURLTestConsecutive
	}
	if options.recoveryConsecutive <= 0 {
		options.recoveryConsecutive = defaultURLTestRecoveryConsec
	}
	if options.maxFailures <= 0 {
		options.maxFailures = defaultURLTestMaxFailures
	}
	if options.fastProbeCooldown <= 0 {
		options.fastProbeCooldown = defaultURLTestFastProbeCooldown
	}
	history := service.PtrFromContext[urltest.HistoryStorage](ctx)
	if history == nil {
		return nil, E.New("missing URL test history storage")
	}
	return &URLTestGroup{
		ctx:                          ctx,
		outbound:                     outboundManager,
		logger:                       logger,
		outbounds:                    outbounds,
		link:                         options.link,
		interval:                     options.interval,
		mode:                         options.mode,
		tolerance:                    options.tolerance,
		window:                       options.window,
		maxLossRate:                  options.maxLossRate,
		consecutive:                  options.consecutive,
		recoveryConsecutive:          options.recoveryConsecutive,
		maxFailures:                  options.maxFailures,
		fastProbeCooldown:            options.fastProbeCooldown,
		idleTimeout:                  options.idleTimeout,
		history:                      history,
		scores:                       make(map[string]*outboundScore),
		close:                        make(chan struct{}),
		pause:                        service.FromContext[pause.Manager](ctx),
		interruptGroup:               interrupt.NewGroup(),
		interruptExternalConnections: options.interruptExternalConnections,
	}, nil
}

func (g *URLTestGroup) PostStart() {
	g.access.Lock()
	defer g.access.Unlock()
	g.started.Store(true)
	g.lastActive.Store(time.Now())
	go g.CheckOutbounds(g.ctx, false)
}

func (g *URLTestGroup) Touch() {
	if !g.started.Load() {
		return
	}
	g.access.Lock()
	defer g.access.Unlock()
	if g.ticker != nil {
		g.lastActive.Store(time.Now())
		return
	}
	ticker := time.NewTicker(g.interval)
	g.ticker = ticker
	g.pauseCallback = pause.RegisterTicker(g.pause, ticker, g.interval, nil)
	go g.loopCheck(ticker, g.close)
}

func (g *URLTestGroup) Close() error {
	g.access.Lock()
	defer g.access.Unlock()
	g.closed = true
	if g.ticker == nil {
		return nil
	}
	g.ticker.Stop()
	g.ticker = nil
	g.pause.UnregisterCallback(g.pauseCallback)
	g.pauseCallback = nil
	close(g.close)
	return nil
}

func (g *URLTestGroup) scoreConfig() urlTestScoreConfig {
	return urlTestScoreConfig{
		window:              g.window,
		maxFailures:         g.maxFailures,
		maxLossRate:         g.maxLossRate,
		recoveryConsecutive: g.recoveryConsecutive,
	}
}

func (g *URLTestGroup) RecordDialFailure(outboundTag string, destination M.Socksaddr, err error) {
	if err == nil || g.ctx.Err() != nil {
		return
	}
	if g.pause != nil && (g.pause.IsDevicePaused() || g.pause.IsNetworkPaused()) {
		return
	}
	target := destination.AddrString()
	if target == "" {
		return
	}
	g.access.Lock()
	if !g.started.Load() || g.closed || g.selected == nil || g.selected.Tag() != outboundTag {
		g.access.Unlock()
		return
	}
	trigger := g.passiveTracker.record(outboundTag, target, time.Now(), defaultURLTestPassiveWindow, defaultURLTestPassiveThreshold, g.fastProbeCooldown)
	g.access.Unlock()
	if trigger && !g.checking.Load() {
		g.logger.Debug("passive dial failures on ", outboundTag, ", triggering fast probe")
		go g.CheckOutbounds(g.ctx, true)
	}
}

func (g *URLTestGroup) snapshotSelected() adapter.Outbound {
	g.access.Lock()
	defer g.access.Unlock()
	if g.selected != nil {
		return g.selected
	}
	if len(g.outbounds) == 0 {
		return nil
	}
	g.selected = g.outbounds[0]
	return g.selected
}

func (g *URLTestGroup) loopCheck(ticker *time.Ticker, closeChan <-chan struct{}) {
	if time.Since(g.lastActive.Load()) > g.interval {
		g.lastActive.Store(time.Now())
		g.CheckOutbounds(g.ctx, false)
	}
	for {
		select {
		case <-closeChan:
			return
		case <-ticker.C:
		}
		if time.Since(g.lastActive.Load()) > g.idleTimeout {
			g.access.Lock()
			if g.ticker == ticker {
				g.ticker.Stop()
				g.ticker = nil
				g.pause.UnregisterCallback(g.pauseCallback)
				g.pauseCallback = nil
			}
			g.access.Unlock()
			return
		}
		g.CheckOutbounds(g.ctx, false)
	}
}

func (g *URLTestGroup) CheckOutbounds(ctx context.Context, force bool) {
	_, _ = g.urlTest(ctx, force)
}

func (g *URLTestGroup) URLTest(ctx context.Context) (map[string]uint16, error) {
	return g.urlTest(ctx, true)
}

func (g *URLTestGroup) urlTest(ctx context.Context, force bool) (map[string]uint16, error) {
	if g.checking.Swap(true) {
		return make(map[string]uint16), nil
	}
	defer g.checking.Store(false)
	results := g.probe(ctx)
	g.access.Lock()
	for _, result := range results {
		g.recordLocked(result)
	}
	g.access.Unlock()
	g.publishScores(results)
	g.performUpdateCheck()
	g.access.Lock()
	if g.ticker != nil && !g.pause.IsPaused() {
		g.ticker.Reset(g.interval)
	}
	g.access.Unlock()
	return g.delayMap(), nil
}

func (g *URLTestGroup) probe(ctx context.Context) []urlTestProbe {
	b, _ := batch.New(ctx, batch.WithConcurrencyNum[any](10))
	var (
		access  sync.Mutex
		results []urlTestProbe
	)
	for _, detour := range g.outbounds {
		detour := detour
		tag := detour.Tag()
		b.Go(tag, func() (any, error) {
			if ctx.Err() != nil {
				return nil, nil
			}
			testCtx, cancel := context.WithTimeout(ctx, C.TCPTimeout)
			defer cancel()
			delay, err := urltest.URLTest(testCtx, g.link, detour)
			if ctx.Err() != nil {
				return nil, nil
			}
			access.Lock()
			results = append(results, urlTestProbe{tag: tag, delay: delay, err: err})
			access.Unlock()
			return nil, nil
		})
	}
	b.Wait()
	return results
}

func (g *URLTestGroup) recordLocked(result urlTestProbe) {
	score := g.scores[result.tag]
	if score == nil {
		score = &outboundScore{}
		g.scores[result.tag] = score
	}
	if result.err != nil {
		g.logger.Debug("outbound ", result.tag, " unavailable: ", result.err)
	} else {
		g.logger.Debug("outbound ", result.tag, " available: ", result.delay, "ms")
	}
	alive, median, died, reason := score.record(result.delay, result.err != nil, g.scoreConfig())
	if died {
		g.logger.Info("outbound ", result.tag, " marked unavailable: ", reason)
	} else if reason == "recovered" {
		g.logger.Info("outbound ", result.tag, " recovered")
	}
	score.pendingMedian = median
	score.pendingAlive = alive
	score.pendingDied = died
	score.pendingSuccess = result.err == nil
	score.pending = true
}

func (g *URLTestGroup) publishScores(results []urlTestProbe) {
	type historyUpdate struct {
		tag    string
		delay  uint16
		remove bool
	}
	g.access.Lock()
	updates := make([]historyUpdate, 0, len(results))
	seen := make(map[string]bool, len(results))
	for _, result := range results {
		seen[result.tag] = true
	}
	for tag, score := range g.scores {
		if !seen[tag] || !score.pending {
			continue
		}
		score.pending = false
		if score.pendingDied {
			updates = append(updates, historyUpdate{tag: tag, remove: true})
			continue
		}
		if score.pendingSuccess && score.pendingAlive {
			updates = append(updates, historyUpdate{tag: tag, delay: score.pendingMedian})
		}
	}
	g.access.Unlock()
	for _, update := range updates {
		if update.remove {
			g.history.DeleteURLTestHistory(update.tag)
			continue
		}
		g.history.StoreURLTestHistory(update.tag, &adapter.URLTestHistory{
			Time:  time.Now(),
			Delay: update.delay,
		})
	}
}

func (g *URLTestGroup) delayMap() map[string]uint16 {
	g.access.Lock()
	defer g.access.Unlock()
	result := make(map[string]uint16)
	for _, detour := range g.outbounds {
		score := g.scores[detour.Tag()]
		if score == nil || !score.alive {
			continue
		}
		result[detour.Tag()] = score.median()
	}
	return result
}

func (g *URLTestGroup) performUpdateCheck() {
	g.updateAccess.Lock()
	defer g.updateAccess.Unlock()
	g.access.Lock()
	order := make([]urlTestView, 0, len(g.outbounds))
	for _, detour := range g.outbounds {
		score := g.scores[detour.Tag()]
		view := urlTestView{tag: detour.Tag()}
		if score != nil {
			view.alive = score.alive
			view.down = score.down
			view.recovering = score.recovering()
			if score.alive || view.recovering {
				view.median = score.median()
				view.score = score.compositeScore()
			}
		}
		order = append(order, view)
	}
	current := ""
	if g.selected != nil {
		current = g.selected.Tag()
	}
	choice := chooseURLTest(g.mode, order, current, g.tolerance, g.consecutive, g.streakTag, g.streak)
	g.streakTag = choice.streakTag
	g.streak = choice.streak
	var next adapter.Outbound
	for _, detour := range g.outbounds {
		if detour.Tag() == choice.selected {
			next = detour
			break
		}
	}
	previous := g.selected
	changed := previous != nil && next != nil && previous.Tag() != next.Tag()
	if next != nil {
		g.selected = next
	}
	g.access.Unlock()
	if changed {
		g.logger.Info("urltest selected ", next.Tag(), ": ", choice.reason)
		g.interruptGroup.Interrupt(g.interruptExternalConnections)
		g.history.NotifyUpdated()
	}
}

type urlTestResult struct {
	delay uint16
	err   error
}

type urlTestBatch struct {
	ctx      context.Context
	outbound adapter.OutboundManager
	history  *urltest.HistoryStorage
	logger   log.Logger
	batch    *batch.Batch[any]
	checked  map[string]bool
	groups   []adapter.OutboundGroup
	access   sync.Mutex
	result   map[string]uint16
	stored   map[string]*adapter.URLTestHistory
	deleted  []string
}

func URLTestOutbounds(ctx context.Context, outboundManager adapter.OutboundManager, history *urltest.HistoryStorage, logger log.Logger, outbounds []adapter.Outbound, link string, interval time.Duration, force bool) map[string]uint16 {
	result := urlTestOutbounds(ctx, outboundManager, history, logger, outbounds, link, interval, force)
	history.NotifyUpdated()
	return result
}

func urlTestOutbounds(ctx context.Context, outboundManager adapter.OutboundManager, history *urltest.HistoryStorage, logger log.Logger, outbounds []adapter.Outbound, link string, interval time.Duration, force bool) map[string]uint16 {
	b, _ := batch.New(ctx, batch.WithConcurrencyNum[any](10))
	testBatch := &urlTestBatch{
		ctx:      ctx,
		outbound: outboundManager,
		history:  history,
		logger:   logger,
		batch:    b,
		checked:  make(map[string]bool),
		result:   make(map[string]uint16),
		stored:   make(map[string]*adapter.URLTestHistory),
	}
	testBatch.test(outbounds, link, interval, force)
	b.Wait()
	history.UpdateURLTestHistory(testBatch.stored, testBatch.deleted)
	for _, outboundGroup := range testBatch.groups {
		groupHistory := history.LoadURLTestHistory(RealTag(outboundGroup, N.NetworkTCP))
		if groupHistory != nil {
			testBatch.result[outboundGroup.Tag()] = groupHistory.Delay
		}
	}
	return testBatch.result
}

func (b *urlTestBatch) test(outbounds []adapter.Outbound, link string, interval time.Duration, force bool) {
	for _, detour := range outbounds {
		tag := detour.Tag()
		if b.checked[tag] {
			continue
		}
		switch nested := detour.(type) {
		case *URLTest:
			b.checked[tag] = true
			b.groups = append(b.groups, nested)
			b.batch.Go(tag, func() (any, error) {
				nestedResult, _ := nested.group.urlTest(b.ctx, force)
				b.access.Lock()
				maps.Copy(b.result, nestedResult)
				b.access.Unlock()
				return nil, nil
			})
		case adapter.OutboundGroup:
			b.checked[tag] = true
			b.groups = append(b.groups, nested)
			b.test(common.FilterNotNil(common.Map(nested.All(), func(it string) adapter.Outbound {
				member, _ := b.outbound.Outbound(it)
				return member
			})), link, interval, force)
		default:
			history := b.history.LoadURLTestHistory(tag)
			if !force && history != nil && time.Since(history.Time) < interval {
				continue
			}
			b.checked[tag] = true
			b.batch.Go(tag, func() (any, error) {
				testCtx, cancel := context.WithTimeout(b.ctx, C.TCPTimeout)
				defer cancel()
				testChan := make(chan urlTestResult, 1)
				go func() {
					delay, testErr := urltest.URLTest(testCtx, link, detour)
					testChan <- urlTestResult{delay, testErr}
				}()
				var testResult urlTestResult
				select {
				case testResult = <-testChan:
				case <-testCtx.Done():
					testResult.err = testCtx.Err()
				}
				if testResult.err != nil {
					if b.ctx.Err() != nil {
						return nil, nil
					}
					b.logger.Debug("outbound ", tag, " unavailable: ", testResult.err)
					b.access.Lock()
					b.deleted = append(b.deleted, tag)
					b.access.Unlock()
				} else {
					b.logger.Debug("outbound ", tag, " available: ", testResult.delay, "ms")
					b.access.Lock()
					b.stored[tag] = &adapter.URLTestHistory{
						Time:  time.Now(),
						Delay: testResult.delay,
					}
					b.result[tag] = testResult.delay
					b.access.Unlock()
				}
				return nil, nil
			})
		}
	}
}
