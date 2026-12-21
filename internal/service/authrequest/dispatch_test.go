package authrequest

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.lumeweb.com/portal/core"
	"go.lumeweb.com/portal/db/models"
)

// These tests run with a nil core.Context: dispatch touches the context only
// through the nil-safe logging helpers, and every store-facing dependency is
// a fake here, so no real context is needed. That keeps the suite hermetic and
// race-free under -race.

// fakeResolver is a controllable AuthAccountResolver: accounts maps
// "type:key" to a bound account; binds records BindCredential calls.
type fakeResolver struct {
	accounts  map[string]*models.User
	binds     []bindCall
	bindErr   error
	lookupErr error
	afterBind *models.User // returned by lookups once a bind has been attempted (row appears between lookup and bind)
	nilFirst  bool         // first lookup returns nil (identity unbound at dispatch), later lookups use accounts
}

type bindCall struct {
	userID   uint
	keyType  string
	key      string
	metadata json.RawMessage
}

func (f *fakeResolver) LookupAccount(_ context.Context, keyType string, key string) (*models.User, error) {
	if f.lookupErr != nil {
		return nil, f.lookupErr
	}
	if len(f.binds) > 0 && f.afterBind != nil {
		return f.afterBind, nil
	}
	if f.nilFirst {
		f.nilFirst = false
		return nil, nil
	}
	return f.accounts[keyType+":"+key], nil
}

func (f *fakeResolver) BindCredential(_ context.Context, userID uint, keyType string, key string, metadata json.RawMessage) error {
	f.binds = append(f.binds, bindCall{userID: userID, keyType: keyType, key: key, metadata: metadata})
	return f.bindErr
}

// fakeIssuer records LoginID calls and returns a canned token.
type fakeIssuer struct {
	calls []loginCall
	token string
	err   error
}

type loginCall struct {
	userID   uint
	ip       string
	remember bool
}

func (f *fakeIssuer) LoginID(_ context.Context, id uint, ip string, rememberMe bool) (string, error) {
	f.calls = append(f.calls, loginCall{userID: id, ip: ip, remember: rememberMe})
	if f.err != nil {
		return "", f.err
	}
	return "session-token", nil
}

// fakeUsers implements the slice of core.UserService the create-new path uses;
// the embedded interface stays nil and any other call would panic loudly.
type fakeUsers struct {
	core.UserService
	nextID      uint
	created     []*models.User
	createdOpts []string
	deletedIDs  []uint
	verifiedIDs []uint
	createErr   error
	updateErr   error
}

func (f *fakeUsers) CreateAccount(_ context.Context, email string, _ string, _ bool, opts ...core.CreateAccountOption) (*models.User, error) {
	if f.createErr != nil {
		return nil, f.createErr
	}
	f.nextID++
	user := &models.User{Email: email}
	user.ID = f.nextID
	f.created = append(f.created, user)
	return user, nil
}

func (f *fakeUsers) UpdateAccountInfo(_ context.Context, userID uint, _ map[string]any) error {
	if f.updateErr != nil {
		return f.updateErr
	}
	f.verifiedIDs = append(f.verifiedIDs, userID)
	return nil
}

func (f *fakeUsers) DeleteAccount(_ context.Context, userID uint) error {
	f.deletedIDs = append(f.deletedIDs, userID)
	return nil
}

var _ AuthSessionIssuer = (*fakeIssuer)(nil)

func newTestDispatcher(users core.UserService, resolver *fakeResolver, issuer *fakeIssuer, opts ...Option) *Dispatcher {
	if users == nil {
		users = &fakeUsers{nextID: 100}
	}
	d := NewDispatcher(users, issuer, opts...)
	d.resolver = resolver
	return d
}

func completedRequest(identity string) core.AuthRequest {
	return core.AuthRequest{
		ID:               "req-1",
		Type:             "testflow",
		Status:           core.AuthRequestStatusCompleted,
		AssertedIdentity: json.RawMessage(identity),
	}
}

const testIdentity = `{"type":"testflow","key":"7r4key"}`

func TestDecodeAssertedKeyIdentity(t *testing.T) {
	id, err := DecodeAssertedKeyIdentity(json.RawMessage(testIdentity))
	require.NoError(t, err)
	assert.Equal(t, "testflow", id.Type)
	assert.Equal(t, "7r4key", id.Key)

	_, err = DecodeAssertedKeyIdentity(nil)
	assert.Error(t, err, "empty identity fails closed")

	_, err = DecodeAssertedKeyIdentity(json.RawMessage(`not json`))
	assert.Error(t, err, "malformed identity fails closed")

	_, err = DecodeAssertedKeyIdentity(json.RawMessage(`{"type":"testflow"}`))
	assert.Error(t, err, "missing key fails closed")

	_, err = DecodeAssertedKeyIdentity(json.RawMessage(`{"key":"7r4key"}`))
	assert.Error(t, err, "missing type fails closed")

	id, err = DecodeAssertedKeyIdentity(json.RawMessage(`{"type":" testflow ","key":" 7r4key ","metadata":{"a":1}}`))
	require.NoError(t, err)
	assert.Equal(t, "testflow", id.Type, "fields are trimmed")
	assert.JSONEq(t, `{"a":1}`, string(id.Metadata))
}

func TestDispatch_KnownBindingIssuesSession(t *testing.T) {
	resolver := &fakeResolver{accounts: map[string]*models.User{"testflow:7r4key": testUserEmail(42, "bound@example.com")}}
	issuer := &fakeIssuer{}
	d := newTestDispatcher(nil, resolver, issuer)

	result := d.Dispatch(nil, completedRequest(testIdentity), DispatchActor{IP: "10.0.0.1", Remember: true})

	assert.Equal(t, DispatchStatusSessionIssued, result.Status)
	assert.Equal(t, uint(42), result.UserID)
	assert.Equal(t, "session-token", result.Token)
	require.Len(t, issuer.calls, 1)
	assert.Equal(t, uint(42), issuer.calls[0].userID)
	assert.Equal(t, "10.0.0.1", issuer.calls[0].ip)
	assert.True(t, issuer.calls[0].remember)
}

func TestDispatch_GrantedMetadataIsBoundOnSessionPath(t *testing.T) {
	resolver := &fakeResolver{accounts: map[string]*models.User{"testflow:7r4key": testUser(42)}}
	issuer := &fakeIssuer{}
	d := newTestDispatcher(nil, resolver, issuer)

	req := completedRequest(`{"type":"testflow","key":"7r4key","metadata":{"granted":"cred"}}`)
	result := d.Dispatch(nil, req, DispatchActor{})

	assert.Equal(t, DispatchStatusSessionIssued, result.Status)
	require.Len(t, resolver.binds, 1)
	assert.Equal(t, uint(42), resolver.binds[0].userID)
	assert.JSONEq(t, `{"granted":"cred"}`, string(resolver.binds[0].metadata))
}

func TestDispatch_NoMetadataBindsNothing(t *testing.T) {
	resolver := &fakeResolver{accounts: map[string]*models.User{"testflow:7r4key": testUser(42)}}
	issuer := &fakeIssuer{}
	d := newTestDispatcher(nil, resolver, issuer)

	result := d.Dispatch(nil, completedRequest(testIdentity), DispatchActor{})

	assert.Equal(t, DispatchStatusSessionIssued, result.Status)
	require.Empty(t, resolver.binds, "a metadata-less identity grants nothing and binds nothing")
}

func TestDispatch_UnknownIdentityLinksToAuthenticatedActor(t *testing.T) {
	resolver := &fakeResolver{accounts: map[string]*models.User{}}
	issuer := &fakeIssuer{}
	d := newTestDispatcher(nil, resolver, issuer)

	identity := `{"type":"testflow","key":"7r4key","metadata":{"granted":"cred"}}`
	result := d.Dispatch(nil, completedRequest(identity), DispatchActor{UserID: 7})

	assert.Equal(t, DispatchStatusLinked, result.Status)
	assert.Equal(t, uint(7), result.UserID)
	assert.Empty(t, result.Token, "linking never issues a second session; the actor already holds one")
	require.Empty(t, issuer.calls, "no session issuance on the link path")
	require.Len(t, resolver.binds, 1)
	assert.Equal(t, uint(7), resolver.binds[0].userID)
	assert.JSONEq(t, `{"granted":"cred"}`, string(resolver.binds[0].metadata))
}

func TestDispatch_UnknownIdentityParksConfirmation(t *testing.T) {
	resolver := &fakeResolver{accounts: map[string]*models.User{}}
	issuer := &fakeIssuer{}
	users := &fakeUsers{nextID: 100}
	d := newTestDispatcher(users, resolver, issuer)

	result := d.Dispatch(nil, completedRequest(testIdentity), DispatchActor{})

	assert.Equal(t, DispatchStatusAwaitingConfirmation, result.Status)
	require.Empty(t, users.created, "parking must mutate nothing")
	require.Empty(t, issuer.calls, "parking must issue nothing")
	require.Empty(t, resolver.binds)
}

func TestDispatch_NonCompletedStatusRejected(t *testing.T) {
	resolver := &fakeResolver{accounts: map[string]*models.User{"testflow:7r4key": testUser(42)}}
	issuer := &fakeIssuer{}
	d := newTestDispatcher(nil, resolver, issuer)

	req := completedRequest(testIdentity)
	req.Status = core.AuthRequestStatusPending
	result := d.Dispatch(nil, req, DispatchActor{})

	assert.Equal(t, DispatchStatusRejected, result.Status)
	require.Empty(t, issuer.calls, "unverified state never yields a session")
}

func TestDispatch_MalformedIdentityRejected(t *testing.T) {
	resolver := &fakeResolver{accounts: map[string]*models.User{}}
	issuer := &fakeIssuer{}
	d := newTestDispatcher(nil, resolver, issuer)

	result := d.Dispatch(nil, completedRequest(`garbage`), DispatchActor{UserID: 7})

	assert.Equal(t, DispatchStatusRejected, result.Status)
	require.Empty(t, resolver.binds)
	require.Empty(t, issuer.calls)
}

func TestDispatch_ResolverLookupFailureFailsClosed(t *testing.T) {
	resolver := &fakeResolver{lookupErr: errors.New("store unreachable sentinel")}
	issuer := &fakeIssuer{}
	d := newTestDispatcher(nil, resolver, issuer)

	result := d.Dispatch(nil, completedRequest(testIdentity), DispatchActor{UserID: 7})

	assert.Equal(t, DispatchStatusRejected, result.Status)
	assert.NotContains(t, result.Reason, "sentinel", "operator detail must not surface in the result reason")
	require.Empty(t, issuer.calls)
}

func TestDispatch_SessionIssuanceFailureRejected(t *testing.T) {
	resolver := &fakeResolver{accounts: map[string]*models.User{"testflow:7r4key": testUser(42)}}
	issuer := &fakeIssuer{err: errors.New("login machinery down")}
	d := newTestDispatcher(nil, resolver, issuer)

	result := d.Dispatch(nil, completedRequest(testIdentity), DispatchActor{})

	assert.Equal(t, DispatchStatusRejected, result.Status)
	assert.Empty(t, result.Token)
}

func TestResolveConfirmation_CreateNewAccountProvisionsAndIssuesSession(t *testing.T) {
	resolver := &fakeResolver{accounts: map[string]*models.User{}}
	issuer := &fakeIssuer{}
	users := &fakeUsers{nextID: 100}
	d := newTestDispatcher(users, resolver, issuer)

	identity := `{"type":"testflow","key":"7r4key","metadata":{"granted":"cred"}}`
	parked := d.Dispatch(nil, completedRequest(identity), DispatchActor{})
	require.Equal(t, DispatchStatusAwaitingConfirmation, parked.Status)

	result, err := d.ResolveConfirmation(nil, "req-1", ConfirmationChoice{CreateNewAccount: true}, DispatchActor{IP: "10.0.0.2"})
	require.NoError(t, err)
	assert.Equal(t, DispatchStatusSessionIssued, result.Status)
	assert.Equal(t, uint(101), result.UserID)
	assert.Equal(t, "session-token", result.Token)

	require.Len(t, users.created, 1)
	assert.Equal(t, core.AnonEmail("7r4key"), users.created[0].Email,
		"the new account uses the anon-email format; only internal producers may opt in")
	assert.Equal(t, []uint{101}, users.verifiedIDs, "the account is usable immediately (no mailbox to confirm)")
	require.Len(t, resolver.binds, 1)
	assert.Equal(t, uint(101), resolver.binds[0].userID)
	assert.JSONEq(t, `{"granted":"cred"}`, string(resolver.binds[0].metadata))
	require.Len(t, issuer.calls, 1)
	assert.Equal(t, uint(101), issuer.calls[0].userID)
}

func TestResolveConfirmation_CreateNewAccountRollsBackOnVerifyFailure(t *testing.T) {
	resolver := &fakeResolver{accounts: map[string]*models.User{}}
	issuer := &fakeIssuer{}
	users := &fakeUsers{nextID: 100, updateErr: errors.New("verify mark failed")}
	d := newTestDispatcher(users, resolver, issuer)

	require.Equal(t, DispatchStatusAwaitingConfirmation, d.Dispatch(nil, completedRequest(testIdentity), DispatchActor{}).Status)

	_, err := d.ResolveConfirmation(nil, "req-1", ConfirmationChoice{CreateNewAccount: true}, DispatchActor{})
	assert.Error(t, err)
	assert.Equal(t, []uint{101}, users.deletedIDs,
		"a freshly created account that cannot be made usable is deleted, never orphaned")
	require.Empty(t, issuer.calls)
}

func TestResolveConfirmation_CreateNewAccountRollsBackOnBindFailure(t *testing.T) {
	resolver := &fakeResolver{accounts: map[string]*models.User{}, bindErr: errors.New("bind failed")}
	issuer := &fakeIssuer{}
	users := &fakeUsers{nextID: 100}
	d := newTestDispatcher(users, resolver, issuer)

	identity := `{"type":"testflow","key":"7r4key","metadata":{"granted":"cred"}}`
	require.Equal(t, DispatchStatusAwaitingConfirmation, d.Dispatch(nil, completedRequest(identity), DispatchActor{}).Status)

	_, err := d.ResolveConfirmation(nil, "req-1", ConfirmationChoice{CreateNewAccount: true}, DispatchActor{})
	assert.Error(t, err)
	assert.Equal(t, []uint{101}, users.deletedIDs)
	require.Empty(t, issuer.calls)
}

func TestResolveConfirmation_CreateNewAccountIsIdempotentWhenAlreadyBound(t *testing.T) {
	resolver := &fakeResolver{accounts: map[string]*models.User{"testflow:7r4key": testUser(55)}, nilFirst: true}
	issuer := &fakeIssuer{}
	users := &fakeUsers{nextID: 100}
	d := newTestDispatcher(users, resolver, issuer)

	require.Equal(t, DispatchStatusAwaitingConfirmation, d.Dispatch(nil, completedRequest(testIdentity), DispatchActor{}).Status)

	result, err := d.ResolveConfirmation(nil, "req-1", ConfirmationChoice{CreateNewAccount: true}, DispatchActor{})
	require.NoError(t, err)
	assert.Equal(t, DispatchStatusSessionIssued, result.Status)
	assert.Equal(t, uint(55), result.UserID)
	require.Empty(t, users.created, "a concurrent resolution's account is reused, not duplicated")
}

func TestResolveConfirmation_LinkExistingRequiresAuthenticatedActor(t *testing.T) {
	resolver := &fakeResolver{accounts: map[string]*models.User{}}
	issuer := &fakeIssuer{}
	d := newTestDispatcher(nil, resolver, issuer)

	require.Equal(t, DispatchStatusAwaitingConfirmation, d.Dispatch(nil, completedRequest(testIdentity), DispatchActor{}).Status)

	_, err := d.ResolveConfirmation(nil, "req-1", ConfirmationChoice{CreateNewAccount: false}, DispatchActor{})
	assert.ErrorIs(t, err, ErrChoiceInvalid, "an anonymous confirmer must never attach a credential to a guessed account")
	require.Empty(t, resolver.binds)
}

func TestResolveConfirmation_LinkExistingBindsAndIssuesSession(t *testing.T) {
	resolver := &fakeResolver{accounts: map[string]*models.User{}}
	issuer := &fakeIssuer{}
	d := newTestDispatcher(nil, resolver, issuer)

	identity := `{"type":"testflow","key":"7r4key","metadata":{"granted":"cred"}}`
	require.Equal(t, DispatchStatusAwaitingConfirmation, d.Dispatch(nil, completedRequest(identity), DispatchActor{}).Status)

	result, err := d.ResolveConfirmation(nil, "req-1", ConfirmationChoice{CreateNewAccount: false}, DispatchActor{UserID: 7})
	require.NoError(t, err)
	assert.Equal(t, DispatchStatusSessionIssued, result.Status)
	assert.Equal(t, uint(7), result.UserID)
	assert.Equal(t, "session-token", result.Token)
	require.Len(t, resolver.binds, 1)
	assert.Equal(t, uint(7), resolver.binds[0].userID)
	assert.JSONEq(t, `{"granted":"cred"}`, string(resolver.binds[0].metadata))
}

func TestResolveConfirmation_LinkExistingRejectsConflictWithOtherAccount(t *testing.T) {
	// Unbound at dispatch (parked); by confirm time the identity belongs to
	// another account — a conflict, never a silent merge.
	resolver := &fakeResolver{accounts: map[string]*models.User{"testflow:7r4key": testUser(99)}, nilFirst: true}
	issuer := &fakeIssuer{}
	d := newTestDispatcher(nil, resolver, issuer)

	require.Equal(t, DispatchStatusAwaitingConfirmation, d.Dispatch(nil, completedRequest(testIdentity), DispatchActor{}).Status)

	_, err := d.ResolveConfirmation(nil, "req-1", ConfirmationChoice{CreateNewAccount: false}, DispatchActor{UserID: 7})
	assert.ErrorIs(t, err, ErrChoiceInvalid, "a conflict is never a silent merge")
	require.Empty(t, resolver.binds)
	require.Empty(t, issuer.calls)
}

func TestResolveConfirmation_LinkExistingIsIdempotentForSameAccount(t *testing.T) {
	// Unbound at dispatch (parked); by confirm time the identity already
	// belongs to the actor — idempotent success, not a conflict.
	resolver := &fakeResolver{accounts: map[string]*models.User{"testflow:7r4key": testUser(7)}, nilFirst: true}
	issuer := &fakeIssuer{}
	d := newTestDispatcher(nil, resolver, issuer)

	require.Equal(t, DispatchStatusAwaitingConfirmation, d.Dispatch(nil, completedRequest(testIdentity), DispatchActor{}).Status)

	result, err := d.ResolveConfirmation(nil, "req-1", ConfirmationChoice{CreateNewAccount: false}, DispatchActor{UserID: 7})
	require.NoError(t, err)
	assert.Equal(t, DispatchStatusSessionIssued, result.Status)
	assert.Equal(t, uint(7), result.UserID)
}

func TestResolveConfirmation_UnknownAndExpiredAndSingleUse(t *testing.T) {
	resolver := &fakeResolver{accounts: map[string]*models.User{}}
	issuer := &fakeIssuer{}
	users := &fakeUsers{nextID: 100}
	d := newTestDispatcher(users, resolver, issuer, WithPendingTTL(5*time.Millisecond))

	require.Equal(t, DispatchStatusAwaitingConfirmation, d.Dispatch(nil, completedRequest(testIdentity), DispatchActor{}).Status)

	_, err := d.ResolveConfirmation(nil, "req-unknown", ConfirmationChoice{CreateNewAccount: true}, DispatchActor{})
	assert.ErrorIs(t, err, ErrConfirmationNotFound)

	time.Sleep(10 * time.Millisecond)
	_, err = d.ResolveConfirmation(nil, "req-1", ConfirmationChoice{CreateNewAccount: true}, DispatchActor{})
	assert.ErrorIs(t, err, ErrConfirmationNotFound, "an expired parked choice is unanswerable")

	require.Empty(t, users.created, "no account is provisioned for an unanswerable confirmation")
}

func TestResolveConfirmation_PendingEntryConsumedExactlyOnce(t *testing.T) {
	resolver := &fakeResolver{accounts: map[string]*models.User{}}
	issuer := &fakeIssuer{}
	users := &fakeUsers{nextID: 100}
	d := newTestDispatcher(users, resolver, issuer)

	identity := `{"type":"testflow","key":"7r4key","metadata":{"granted":"cred"}}`
	require.Equal(t, DispatchStatusAwaitingConfirmation, d.Dispatch(nil, completedRequest(identity), DispatchActor{}).Status)

	first, err := d.ResolveConfirmation(nil, "req-1", ConfirmationChoice{CreateNewAccount: true}, DispatchActor{})
	require.NoError(t, err)
	assert.Equal(t, DispatchStatusSessionIssued, first.Status)

	_, err = d.ResolveConfirmation(nil, "req-1", ConfirmationChoice{CreateNewAccount: true}, DispatchActor{})
	assert.ErrorIs(t, err, ErrConfirmationNotFound, "a consumed confirmation cannot be answered twice")
	require.Len(t, users.created, 1, "exactly one account is provisioned across duplicate resolutions")
}

func TestBindGranted_ConflictOnSameAccountIsIdempotent(t *testing.T) {
	resolver := &fakeResolver{
		accounts: map[string]*models.User{"testflow:7r4key": testUser(42)},
		bindErr:  core.NewAccountError(core.ErrKeyKeyIdentityExists, errors.New("row exists")),
	}
	issuer := &fakeIssuer{}
	d := newTestDispatcher(nil, resolver, issuer)

	req := completedRequest(`{"type":"testflow","key":"7r4key","metadata":{"granted":"cred"}}`)
	result := d.Dispatch(nil, req, DispatchActor{})

	assert.Equal(t, DispatchStatusSessionIssued, result.Status, "the row appeared between lookup and bind; it belongs to the same account, so this is idempotent success")
	require.Len(t, issuer.calls, 1)
}

func TestBindGranted_ConflictOnOtherAccountFailsClosed(t *testing.T) {
	// Path 2 (unknown identity, authenticated actor): the credential row
	// appears between lookup and bind, belonging to a different account — a
	// conflict, never a silent merge.
	resolver := &fakeResolver{
		accounts:  map[string]*models.User{},
		bindErr:   core.NewAccountError(core.ErrKeyKeyIdentityExists, errors.New("row exists")),
		afterBind: testUser(99),
	}
	issuer := &fakeIssuer{}
	d := newTestDispatcher(nil, resolver, issuer)

	req := completedRequest(`{"type":"testflow","key":"7r4key","metadata":{"granted":"cred"}}`)
	result := d.Dispatch(nil, req, DispatchActor{UserID: 7})

	assert.Equal(t, DispatchStatusRejected, result.Status)
	assert.Empty(t, result.Token)
	require.Empty(t, issuer.calls, "a conflict with another account never yields a session")
}

func TestNewDispatcherPanicsOnMissingDependencies(t *testing.T) {
	require.Panics(t, func() { NewDispatcher(nil, &fakeIssuer{}) })
	require.Panics(t, func() { NewDispatcher(&fakeUsers{nextID: 1}, nil) })
}

func TestWithPendingTTLRejectsNonPositive(t *testing.T) {
	require.Panics(t, func() { WithPendingTTL(0)(&Dispatcher{}) })
}

// testUser builds a models.User with an explicit ID (gorm.Model's ID is an
// embedded field, so it cannot be set in a composite literal).
func testUser(id uint) *models.User {
	u := &models.User{}
	u.ID = id
	return u
}

func testUserEmail(id uint, email string) *models.User {
	u := testUser(id)
	u.Email = email
	return u
}

// TestDispatcherSweepExpired verifies that parked confirmations whose answer
// window has passed are reclaimed, so abandoned parks on the public create
// route cannot accumulate without bound. Unexpired parks survive, and a second
// sweep is a no-op.
func TestDispatcherSweepExpired(t *testing.T) {
	d := NewDispatcher(&fakeUsers{nextID: 1}, &fakeIssuer{})
	now := time.Now()
	d.recordPending("live", AssertedKeyIdentity{Type: "test", Key: "a"})
	d.recordPending("stale", AssertedKeyIdentity{Type: "test", Key: "b"})

	d.mu.Lock()
	stale := d.pending["stale"]
	stale.expiresAt = now.Add(-time.Minute)
	d.pending["stale"] = stale
	d.mu.Unlock()

	reclaimed := d.SweepExpired(now)
	assert.Equal(t, 1, reclaimed)

	d.mu.Lock()
	_, liveStill := d.pending["live"]
	_, staleStill := d.pending["stale"]
	d.mu.Unlock()
	assert.True(t, liveStill, "unexpired parks survive the sweep")
	assert.False(t, staleStill, "expired parks are reclaimed")

	assert.Equal(t, 0, d.SweepExpired(now), "a second sweep finds nothing to reclaim")
}
