package authrequest

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.lumeweb.com/portal/core"
	"go.lumeweb.com/portal/db/models"
)

// testAuthFlow is a minimal core.AuthFlow whose Poll outcome is configurable,
// so service tests drive completion deterministically via manager.Tick
// instead of waiting on the poll-loop ticker.
type testAuthFlow struct {
	outcome string
	err     error
}

func (f *testAuthFlow) Type() string { return "testflow" }

func (f *testAuthFlow) Create(_ core.Context, _ map[string]any) (json.RawMessage, time.Time, error) {
	return json.RawMessage(`{"nonce":"n","message":"m"}`), time.Time{}, nil
}

func (f *testAuthFlow) Poll(_ core.Context, _ string) (string, error) { return f.outcome, f.err }

func (f *testAuthFlow) TerminalOutcomes() []string { return []string{"verified"} }

var _ core.AuthFlow = (*testAuthFlow)(nil)

// newTestService wires a ServiceImpl directly (white-box): memory store, a
// manager whose completion hook dispatches exactly as the service's startup
// func wires it, and fake account-side dependencies. The poll loop is not
// started; tests drive completion with manager.Tick.
func newTestService(t *testing.T, users core.UserService, issuer AuthSessionIssuer, opts ...Option) *ServiceImpl {
	t.Helper()
	core.ResetAuthFlows()
	t.Cleanup(core.ResetAuthFlows)

	svc := &ServiceImpl{entries: make(map[string]*requestEntry)}
	store := core.NewMemoryAuthRequestStore()
	svc.dispatcher = NewDispatcher(users, issuer, opts...)
	svc.manager = core.NewAuthRequestManager(store, core.AuthRequestConfig{}, func(ctx core.Context, req core.AuthRequest) {
		result := svc.dispatcher.Dispatch(ctx, req, DispatchActor{})
		svc.recordOutcome(req.ID, result)
	})
	return svc
}

func createTestRequest(t *testing.T, svc *ServiceImpl, identity string) (core.AuthRequest, string) {
	t.Helper()
	opts := map[string]any{}
	if identity != "" {
		opts[core.AuthOptAssertedIdentity] = json.RawMessage(identity)
	}
	req, token, err := svc.Create(nil, "testflow", opts)
	require.NoError(t, err)
	require.NotEmpty(t, req.ID)
	require.NotEmpty(t, token)
	return req, token
}

func TestServiceImplID(t *testing.T) {
	svc := newTestService(t, &fakeUsers{nextID: 1}, &fakeIssuer{})
	assert.Equal(t, ServiceID, svc.ID())
}

func TestServiceCreateAndPollScoping(t *testing.T) {
	svc := newTestService(t, &fakeUsers{nextID: 100}, &fakeIssuer{})
	core.RegisterAuthFlow("testflow", &testAuthFlow{})

	req, token := createTestRequest(t, svc, "")

	// Wrong or missing tokens are scope-denied before the store is touched,
	// indistinguishable from a missing request.
	_, _, err := svc.Poll(nil, req.ID, "wrong-token")
	assert.ErrorIs(t, err, core.ErrAuthRequestScopeDenied)
	_, _, err = svc.Poll(nil, req.ID, "")
	assert.ErrorIs(t, err, core.ErrAuthRequestScopeDenied)
	_, _, err = svc.Poll(nil, "req-unknown", token)
	assert.ErrorIs(t, err, core.ErrAuthRequestScopeDenied, "an unscoped caller cannot learn whether an ID exists")

	got, outcome, err := svc.Poll(nil, req.ID, token)
	require.NoError(t, err)
	assert.Equal(t, core.AuthRequestStatusPending, got.Status)
	assert.Equal(t, DispatchResult{}, outcome, "no account outcome before completion")

	// The request is bookkept for the creating caller.
	svc.mu.Lock()
	entry := svc.entries[req.ID]
	svc.mu.Unlock()
	require.NotNil(t, entry)
	assert.Equal(t, token, entry.capabilityToken)
	assert.False(t, entry.hasOutcome)
}

func TestServiceCreateUnregisteredFlowFailsClosed(t *testing.T) {
	svc := newTestService(t, &fakeUsers{nextID: 100}, &fakeIssuer{})

	_, _, err := svc.Create(nil, "no-such-flow", nil)
	assert.ErrorIs(t, err, core.ErrAuthFlowNotRegistered)

	svc.mu.Lock()
	assert.Empty(t, svc.entries, "a rejected creation leaves no bookkeeping behind")
	svc.mu.Unlock()
}

func TestServiceCompletionDispatchesToPollingClient(t *testing.T) {
	resolver := &fakeResolver{accounts: map[string]*models.User{"testflow:7r4key": testUser(42)}}
	issuer := &fakeIssuer{}
	svc := newTestService(t, &fakeUsers{nextID: 100}, issuer, WithCompletionResolver(resolver))
	core.RegisterAuthFlow("testflow", &testAuthFlow{outcome: "verified"})

	req, token := createTestRequest(t, svc, testIdentity)

	// Complete via the poll loop's tick; the completion hook dispatches with a
	// zero actor (framework dispatch has no browser session).
	svc.manager.Tick(nil)

	got, outcome, err := svc.Poll(nil, req.ID, token)
	require.NoError(t, err)
	assert.Equal(t, core.AuthRequestStatusCompleted, got.Status)
	assert.Equal(t, DispatchStatusSessionIssued, outcome.Status)
	assert.Equal(t, uint(42), outcome.UserID)
	assert.Equal(t, "session-token", outcome.Token)
	require.Len(t, issuer.calls, 1)
	assert.Equal(t, uint(42), issuer.calls[0].userID)
}

func TestServiceCancelTerminatesAndBlocksConfirm(t *testing.T) {
	svc := newTestService(t, &fakeUsers{nextID: 100}, &fakeIssuer{})
	core.RegisterAuthFlow("testflow", &testAuthFlow{})

	req, token := createTestRequest(t, svc, testIdentity)

	// Wrong token: scope denied; cancelling never reaches the store.
	err := svc.Cancel(nil, req.ID, "wrong-token")
	assert.ErrorIs(t, err, core.ErrAuthRequestScopeDenied)

	require.NoError(t, svc.Cancel(nil, req.ID, token))

	got, _, err := svc.Poll(nil, req.ID, token)
	require.NoError(t, err)
	assert.Equal(t, core.AuthRequestStatusCancelled, got.Status)

	// A cancelled request can never be confirmed, even with the right token.
	_, err = svc.Confirm(nil, req.ID, token, ConfirmationChoice{CreateNewAccount: true}, DispatchActor{})
	assert.ErrorIs(t, err, core.ErrAuthRequestFinalized)

	svc.mu.Lock()
	entry := svc.entries[req.ID]
	svc.mu.Unlock()
	require.NotNil(t, entry)
	assert.True(t, entry.terminal)
}

func TestServiceConfirmScopedAndConsumedOnce(t *testing.T) {
	resolver := &fakeResolver{accounts: map[string]*models.User{}}
	issuer := &fakeIssuer{}
	svc := newTestService(t, &fakeUsers{nextID: 100}, issuer, WithCompletionResolver(resolver))
	core.RegisterAuthFlow("testflow", &testAuthFlow{outcome: "verified"})

	req, token := createTestRequest(t, svc, testIdentity)

	// Framework dispatch (zero actor) parks the confirmation.
	svc.manager.Tick(nil)
	got, _, err := svc.Poll(nil, req.ID, token)
	require.NoError(t, err)
	assert.Equal(t, core.AuthRequestStatusCompleted, got.Status)

	// Scope is proven before the dispatcher's pending choice is consumed.
	_, err = svc.Confirm(nil, req.ID, "wrong-token", ConfirmationChoice{CreateNewAccount: true}, DispatchActor{})
	assert.ErrorIs(t, err, core.ErrAuthRequestScopeDenied)

	result, err := svc.Confirm(nil, req.ID, token, ConfirmationChoice{CreateNewAccount: true}, DispatchActor{IP: "10.0.0.9"})
	require.NoError(t, err)
	assert.Equal(t, DispatchStatusSessionIssued, result.Status)
	assert.Equal(t, uint(101), result.UserID)
	assert.Equal(t, "session-token", result.Token)

	// Consumed exactly once; the outcome rides to polling clients.
	_, err = svc.Confirm(nil, req.ID, token, ConfirmationChoice{CreateNewAccount: true}, DispatchActor{})
	assert.ErrorIs(t, err, ErrConfirmationNotFound)

	got, outcome, err := svc.Poll(nil, req.ID, token)
	require.NoError(t, err)
	assert.Equal(t, core.AuthRequestStatusCompleted, got.Status)
	assert.Equal(t, DispatchStatusSessionIssued, outcome.Status)
	assert.Equal(t, "session-token", outcome.Token)
}

func TestServiceConfirmWithoutParkingRejects(t *testing.T) {
	svc := newTestService(t, &fakeUsers{nextID: 100}, &fakeIssuer{})
	core.RegisterAuthFlow("testflow", &testAuthFlow{})

	req, token := createTestRequest(t, svc, testIdentity)

	// Never completed, never parked: nothing to answer.
	_, err := svc.Confirm(nil, req.ID, token, ConfirmationChoice{CreateNewAccount: true}, DispatchActor{})
	assert.ErrorIs(t, err, ErrConfirmationNotFound)
}

func TestServiceRetentionSweepsFinalizedBookkeeping(t *testing.T) {
	svc := newTestService(t, &fakeUsers{nextID: 100}, &fakeIssuer{})
	core.RegisterAuthFlow("testflow", &testAuthFlow{})

	req, token := createTestRequest(t, svc, "")
	require.NoError(t, svc.Cancel(nil, req.ID, token))

	// Age the bookkeeping past the retention horizon; the store itself still
	// answers polls (its own eviction window is longer).
	svc.mu.Lock()
	svc.entries[req.ID].expiresAt = time.Now().Add(-entryRetentionGrace - time.Hour)
	svc.lastSweep = time.Now().Add(-2 * sweepInterval) // make the next sweep due
	svc.mu.Unlock()

	// The next creation sweeps stale finalized bookkeeping.
	_, _ = createTestRequest(t, svc, "")

	got, _, err := svc.Poll(nil, req.ID, token)
	require.NoError(t, err)
	assert.Equal(t, core.AuthRequestStatusCancelled, got.Status)

	svc.mu.Lock()
	_, stillTracked := svc.entries[req.ID]
	svc.mu.Unlock()
	assert.False(t, stillTracked, "finalized bookkeeping past the retention horizon is dropped")
}

// TestServiceSweepDropsAbandonedEntriesAndExpiredParks covers the unbounded-
// growth findings: an abandoned request (never polled or cancelled) must age
// out like a finalized one, and parked confirmations whose holders never
// answer must be reclaimed at pendingTTL instead of accumulating forever on
// the public create route.
func TestServiceSweepDropsAbandonedEntriesAndExpiredParks(t *testing.T) {
	svc := newTestService(t, &fakeUsers{nextID: 100}, &fakeIssuer{})
	core.RegisterAuthFlow("testflow", &testAuthFlow{})

	abandoned, _ := createTestRequest(t, svc, "")

	svc.dispatcher.mu.Lock()
	svc.dispatcher.pending["stale-park"] = pendingConfirmation{
		identity:  AssertedKeyIdentity{Type: "test", Key: "k"},
		createdAt: time.Now().Add(-pendingTTL - time.Hour),
		expiresAt: time.Now().Add(-time.Hour),
	}
	svc.dispatcher.mu.Unlock()

	svc.mu.Lock()
	svc.entries[abandoned.ID].expiresAt = time.Now().Add(-entryRetentionGrace - time.Hour)
	svc.lastSweep = time.Now().Add(-2 * sweepInterval) // make the next sweep due
	svc.mu.Unlock()

	_, _ = createTestRequest(t, svc, "")

	svc.mu.Lock()
	_, stillTracked := svc.entries[abandoned.ID]
	svc.mu.Unlock()
	assert.False(t, stillTracked, "abandoned bookkeeping past the retention horizon is dropped")

	svc.dispatcher.mu.Lock()
	_, parkStill := svc.dispatcher.pending["stale-park"]
	svc.dispatcher.mu.Unlock()
	assert.False(t, parkStill, "expired parked confirmations are reclaimed by the sweep")
}
