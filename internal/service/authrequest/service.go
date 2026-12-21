package authrequest

import (
	"crypto/subtle"
	"fmt"
	"sync"
	"time"

	"go.lumeweb.com/portal/core"
	"go.uber.org/zap"
)

// ServiceID is the portal registry ID of the auth request service: the owner
// of the lifecycle manager, the account dispatcher, and the HTTP surface's
// data plane.
const ServiceID = "auth_request"

// AuthRequestService is the application-facing surface over the auth request
// lifecycle. It composes the framework manager with account dispatch and adds
// the two things the lifecycle deliberately does not own: delivery of the
// dispatch outcome to the capability-token holder, and capability scoping of
// confirmation choices (the dispatcher parks confirmations by request ID;
// this service proves the caller is the creating browser before answering).
//
// Fail closed throughout: no session without verified completion, scope
// denials are indistinguishable from missing requests, and terminal requests
// can never be resurrected. Identity and key state are never cached here or
// below: every operation hits the underlying stores afresh.
type AuthRequestService interface {
	// Create starts a request of the given flow type and returns the stored
	// request plus the capability token that scopes polling, cancellation,
	// and confirmation to this caller. The token must be kept by the client;
	// it is never recoverable server-side beyond scoping checks.
	Create(ctx core.Context, flowType string, opts map[string]any) (core.AuthRequest, string, error)

	// Poll reads a request for the creating caller and reports the account
	// dispatch outcome once the framework has completed it. The outcome is
	// zero-valued while the request is not completed; when dispatch parked a
	// confirmation, Dispatch.Status is DispatchStatusAwaitingConfirmation and
	// no session exists yet. A session token appears only for capability-token
	// holders and only after verified completion.
	Poll(ctx core.Context, id string, capabilityToken string) (core.AuthRequest, DispatchResult, error)

	// Cancel terminates an active request, scoped like Poll. Cancelling a
	// parked confirmation makes it unanswerable: the pending choice is
	// rejected as finalized at confirm time.
	Cancel(ctx core.Context, id string, capabilityToken string) error

	// Confirm answers a parked confirmation (dispatch path 3) on behalf of the
	// creating caller. The capability token must match the one issued at
	// creation; an anonymous actor may only choose create-new-account —
	// linking to an existing account requires an authenticated session, which
	// the dispatcher enforces. A session is issued only after the choice is
	// made and the account state is bound.
	Confirm(ctx core.Context, id string, capabilityToken string, choice ConfirmationChoice, actor DispatchActor) (DispatchResult, error)

	core.Service
}

var _ AuthRequestService = (*ServiceImpl)(nil)

// entryRetentionGrace mirrors the framework's store retention horizon: tokens
// and dispatch outcomes stay retrievable while a finalized request is still
// readable, then get dropped so bookkeeping stays bounded.
const entryRetentionGrace = 24 * time.Hour

// sweepInterval throttles retention sweeps. Expiry-based dropping keeps the
// bookkeeping bounded by the retention horizon, but a full scan on every
// public create/poll/cancel call would still cost O(entries) per request; a
// minute keeps reclamation prompt relative to the 24h horizon while making
// bursts cheap.
const sweepInterval = time.Minute

// ServiceImpl owns the auth request lifecycle for one portal process: the
// framework manager (poll loop, expiry, exactly-once completion dispatch),
// the account dispatcher (session issuance, linking, confirmations), and the
// per-request bookkeeping the HTTP surface needs — capability tokens for
// scoping confirmation choices and the dispatch outcome delivered to polling
// clients. It is stateless with respect to identity and key data: every
// operation hits the underlying stores afresh, never a cache.
type ServiceImpl struct {
	*core.BaseComponent

	manager    *core.AuthRequestManager
	dispatcher *Dispatcher

	mu      sync.Mutex
	entries map[string]*requestEntry

	lastSweep time.Time // throttles retention sweeps; holders of mu
}

// requestEntry is the per-request bookkeeping keyed by request ID. The
// capability token scopes confirmation choices to the creating caller; the
// outcome carries the dispatch result (including any issued session token)
// to polling clients holding that token.
type requestEntry struct {
	capabilityToken string
	outcome         DispatchResult
	hasOutcome      bool
	expiresAt       time.Time
	terminal        bool
}

// NewService builds the service. The manager, dispatcher, and bookkeeping are
// constructed once the context is wired (startup func), with the framework's
// default configuration: the concept package owns validation and defaults,
// and a config-delivered core.AuthRequestConfig can be substituted by
// embedders constructing the manager directly.
func NewService() (core.Service, []core.ContextBuilderOption, error) {
	svc := &ServiceImpl{
		entries: make(map[string]*requestEntry),
	}

	opts := core.ContextOptions(
		core.ContextWithStartupFunc(func(ctx core.Context) error {
			users := core.GetService[core.UserService](ctx, core.USER_SERVICE)
			auth := core.GetService[core.AuthService](ctx, core.AUTH_SERVICE)
			if users == nil || auth == nil {
				return fmt.Errorf("auth request service requires user and auth services")
			}

			store := core.NewMemoryAuthRequestStore()
			svc.dispatcher = NewDispatcher(users, auth)
			svc.manager = core.NewAuthRequestManager(store, core.AuthRequestConfig{}, func(ctx core.Context, req core.AuthRequest) {
				// Framework dispatch runs without a browser session (the poll
				// loop has no actor), so unknown identities always park for
				// confirmation; known bindings still resolve to sessions that
				// polling clients can pick up via Poll.
				result := svc.dispatcher.Dispatch(ctx, req, DispatchActor{})
				svc.recordOutcome(req.ID, result)
			})

			svc.manager.Start(ctx)
			ctx.Logger().Info("auth request service started",
				zap.Duration("ttl", svc.manager.Config().TTL),
				zap.Duration("pollInterval", svc.manager.Config().PollInterval))
			return nil
		}),
		core.ContextWithExitFunc(func(ctx core.Context) error {
			if svc.manager != nil {
				svc.manager.Stop()
			}
			return nil
		}),
	)

	return svc, opts, nil
}

// ID identifies the service in the portal registry.
func (s *ServiceImpl) ID() string { return ServiceID }

// Create starts a request of the given flow type and returns the capability
// token that scopes it to this caller.
func (s *ServiceImpl) Create(ctx core.Context, flowType string, opts map[string]any) (core.AuthRequest, string, error) {
	req, token, err := s.manager.Create(ctx, flowType, opts)
	if err != nil {
		s.logFailure(ctx, "auth request create failed", zap.String("flow_type", flowType), zap.Error(err))
		return core.AuthRequest{}, "", err
	}

	now := time.Now()
	s.mu.Lock()
	s.entries[req.ID] = &requestEntry{capabilityToken: token, expiresAt: req.ExpiresAt}
	s.sweepLocked(now)
	s.mu.Unlock()

	s.logAudit(ctx, "auth request created",
		zap.String("request_id", req.ID), zap.String("flow_type", flowType), zap.Time("expires_at", req.ExpiresAt))
	return req, token, nil
}

// Poll reads a request for the creating caller and reports the account
// dispatch outcome once completed. Scope is verified by the manager before
// the store is touched, so unscoped callers cannot learn whether an ID exists.
func (s *ServiceImpl) Poll(ctx core.Context, id string, capabilityToken string) (core.AuthRequest, DispatchResult, error) {
	req, err := s.manager.Get(ctx, id, capabilityToken)
	if err != nil {
		// Scope denials stay indistinguishable from missing requests.
		return core.AuthRequest{}, DispatchResult{}, err
	}

	s.mu.Lock()
	entry := s.entries[id]
	if entry != nil {
		entry.expiresAt = req.ExpiresAt
		entry.terminal = req.Status.IsTerminal()
	}
	outcome := DispatchResult{}
	if entry != nil && entry.hasOutcome && req.Status == core.AuthRequestStatusCompleted {
		outcome = entry.outcome
	}
	s.sweepLocked(time.Now())
	s.mu.Unlock()

	return req, outcome, nil
}

// Cancel terminates an active request, scoped like Poll. A cancelled request
// can never be confirmed afterwards: Confirm rejects finalized requests before
// the dispatcher's pending choice is consumed.
func (s *ServiceImpl) Cancel(ctx core.Context, id string, capabilityToken string) error {
	if err := s.manager.Cancel(ctx, id, capabilityToken); err != nil {
		s.logFailure(ctx, "auth request cancel failed", zap.String("request_id", id), zap.Error(err))
		return err
	}

	s.mu.Lock()
	if entry := s.entries[id]; entry != nil {
		entry.terminal = true
	}
	s.sweepLocked(time.Now())
	s.mu.Unlock()

	s.logAudit(ctx, "auth request cancelled", zap.String("request_id", id))
	return nil
}

// Confirm answers a parked confirmation on behalf of the creating caller. The
// capability token must match the one issued at creation; without it, anyone
// who learned a request ID could resolve its identity as themselves. Fail
// closed: scope denial, finalized requests, and invalid choices all reject
// before any account state is touched.
func (s *ServiceImpl) Confirm(ctx core.Context, id string, capabilityToken string, choice ConfirmationChoice, actor DispatchActor) (DispatchResult, error) {
	// Scope check first: the dispatcher parks by request ID alone, so this
	// service is what proves the confirmer is the creating browser.
	s.mu.Lock()
	entry := s.entries[id]
	scopeOK := entry != nil && capabilityToken != "" &&
		subtle.ConstantTimeCompare([]byte(entry.capabilityToken), []byte(capabilityToken)) == 1
	s.mu.Unlock()

	if !scopeOK {
		s.logFailure(ctx, "confirmation scope denied", zap.String("request_id", id))
		return DispatchResult{}, core.ErrAuthRequestScopeDenied
	}

	// Finalized requests (cancelled or expired) can never be confirmed, even
	// if a pending choice still sits in the dispatcher's window.
	req, err := s.manager.Get(ctx, id, capabilityToken)
	if err != nil {
		s.logFailure(ctx, "confirmation request lookup failed", zap.String("request_id", id), zap.Error(err))
		return DispatchResult{}, err
	}
	if req.Status == core.AuthRequestStatusCancelled || req.Status == core.AuthRequestStatusExpired {
		s.logFailure(ctx, "confirmation refused: request finalized", zap.String("request_id", id), zap.String("status", string(req.Status)))
		return DispatchResult{}, core.ErrAuthRequestFinalized
	}

	result, err := s.dispatcher.ResolveConfirmation(ctx, id, choice, actor)
	if err != nil {
		s.logFailure(ctx, "confirmation resolution failed", zap.String("request_id", id), zap.Error(err))
		return DispatchResult{}, err
	}

	s.recordOutcome(id, result)
	s.logAudit(ctx, "confirmation resolved",
		zap.String("request_id", id), zap.String("status", string(result.Status)),
		zap.Bool("create_new_account", choice.CreateNewAccount), zap.Uint("user_id", result.UserID))
	return result, nil
}

// recordOutcome stores the dispatch result for a request so polling clients
// holding the capability token can retrieve it (including any session token).
func (s *ServiceImpl) recordOutcome(requestID string, result DispatchResult) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry := s.entries[requestID]
	if entry == nil {
		// Bookkeeping was swept or never created (e.g. dispatch for a request
		// created before this process's entries existed). Outcomes are delivery
		// aids, not state; the account side is already settled by the dispatcher.
		return
	}
	entry.outcome = result
	entry.hasOutcome = true
	if result.Status == DispatchStatusRejected {
		entry.terminal = false // rejected dispatch does not finalize the request
	}
}

// sweepLocked drops bookkeeping past the retention horizon and reclaims
// expired parked confirmations. Entries are dropped whether or not they were
// finalized: an abandoned request ages out exactly like a cancelled one, and
// the manager's own store applies the same horizon, so nothing readable is
// lost early. Sweeps are throttled to keep the public routes cheap. Callers
// hold s.mu; the dispatcher guards its own map, and no path takes the
// dispatcher lock before s.mu, so the nesting is safe.
func (s *ServiceImpl) sweepLocked(now time.Time) {
	if now.Sub(s.lastSweep) < sweepInterval {
		return
	}
	s.lastSweep = now
	for id, entry := range s.entries {
		if now.After(entry.expiresAt.Add(entryRetentionGrace)) {
			delete(s.entries, id)
		}
	}
	if s.dispatcher != nil {
		s.dispatcher.SweepExpired(now)
	}
}

// logAudit/logFailure are nil-safe operator logging following the framework's
// conventions: detail goes to logs only; callers map failures to generic
// browser-facing errors.
func (s *ServiceImpl) logAudit(ctx core.Context, msg string, fields ...zap.Field) {
	if ctx == nil || ctx.Logger() == nil {
		return
	}
	ctx.Logger().Info(msg, fields...)
}

func (s *ServiceImpl) logFailure(ctx core.Context, msg string, fields ...zap.Field) {
	if ctx == nil || ctx.Logger() == nil {
		return
	}
	ctx.Logger().Error(msg, fields...)
}
