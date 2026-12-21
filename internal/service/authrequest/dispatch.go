// Package authrequest owns the account-dispatch side of the auth request
// lifecycle for the dashboard plugin: when a flow completes with a verified
// asserted identity, something has to decide what that verified state becomes
// — a session for an existing account, a link onto the current browser
// session's account, or nothing at all until a human confirms.
//
// The lifecycle engine (manager, store, FSM, capability tokens) is published
// portal core; the dispatch contract below is deliberately dashboard-owned:
// portal core is frozen for this feature and the pinned module does not carry
// these types, so the plugin supplies the consumer of the manager's
// CompletionDispatcher hook itself. Semantics mirror the reviewed portal-side
// dispatch implementation exactly.
//
// Dispatch paths:
//  1. Known binding   — the resolver maps the asserted identity to an account;
//     a session is issued via the existing login machinery and, when the flow
//     granted a credential, it is stored with AddKeyIdentity semantics.
//  2. Unknown identity + authenticated browser session — link the credential
//     to the current user (same semantics as the key-identity connect route).
//     No new session: the actor already has one.
//  3. Unknown identity + no session — a confirmation step. Nothing is issued
//     or mutated; the request parks as awaiting-confirmation on the account
//     side until the user explicitly chooses create-new-account or
//     link-to-existing (ResolveConfirmation). Mandatory for out-of-band
//     flows: anyone who saw the QR must not be able to answer as themselves.
//
// Fail closed everywhere: no session without verified completion, malformed or
// missing asserted identity is rejected, and every rejection logs detail for
// operators behind a generic reason string (browser-facing surfaces map
// rejections to their own generic errors). Identity and key state are never
// cached: every dispatch hits the resolver afresh.
//
// The store choice sits behind AuthAccountResolver: the default is the
// key_identities table via core.UserService (KeyIdentitiesResolver). A
// federation store (SocialAccount/LoginOrLink) would implement the same
// interface — open question Q3, undecided; account creation for the
// create-new confirmation path currently rides UserService's anon-email
// provisioning and must keep composing with the anon-email squatting guard
// (portal PR #1893): only core.WithInternalAnonEmail opts into the anon email
// format.

package authrequest

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"go.lumeweb.com/portal/core"
	"go.lumeweb.com/portal/db/models"
	"go.uber.org/zap"
)

// pendingTTL is how long an unresolved confirmation choice stays answerable.
// takePending reclaims only the entry of the request being answered, so parks
// whose holders never answer would otherwise accumulate on the public create
// route; the service's retention sweep calls SweepExpired to reclaim them. A
// DB-backed dispatcher would implement equivalent cleanup with a retention job.
const pendingTTL = 10 * time.Minute

// DispatchActor is the browser-session context a dispatch may run with.
// UserID == 0 means no authenticated session (the poll loop or an anonymous
// caller); IP and Remember feed the existing login machinery's session issue.
type DispatchActor struct {
	UserID   uint
	IP       string
	Remember bool
}

// AssertedKeyIdentity is the account-dispatch shape of
// core.AuthRequest.AssertedIdentity.
//
// Core carries the asserted identity as opaque JSON and never interprets it;
// this codec is the contract the dispatch side applies when a flow completes.
// Type is a key-identity registry key (e.g. "dash", "ethereum"), Key is the
// handler-normalized account key (NormalizeKey output — for Dash that is the
// base58 identity ID; DPNS names are display-only and never the account key),
// and Metadata is the credential data the flow granted, if any. Unknown top-
// level fields are ignored so flows can carry additive context without
// breaking dispatch.
type AssertedKeyIdentity struct {
	Type     string
	Key      string
	Metadata json.RawMessage
}

// DecodeAssertedKeyIdentity decodes a completed request's asserted identity.
// Fails closed on empty, malformed, or field-incomplete payloads: a dispatch
// without a usable identity is rejected, never guessed at.
func DecodeAssertedKeyIdentity(raw json.RawMessage) (AssertedKeyIdentity, error) {
	if len(raw) == 0 {
		return AssertedKeyIdentity{}, errors.New("asserted identity is empty")
	}
	var payload struct {
		Type     string          `json:"type"`
		Key      string          `json:"key"`
		Metadata json.RawMessage `json:"metadata"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return AssertedKeyIdentity{}, fmt.Errorf("asserted identity malformed: %w", err)
	}
	id := AssertedKeyIdentity{
		Type:     strings.TrimSpace(payload.Type),
		Key:      strings.TrimSpace(payload.Key),
		Metadata: payload.Metadata,
	}
	if id.Type == "" || id.Key == "" {
		return AssertedKeyIdentity{}, errors.New("asserted identity missing type or key")
	}
	return id, nil
}

// AuthAccountResolver decides which account an asserted identity maps to and
// binds granted credentials. This is the store-choice seam (open question Q3):
// the default implementation is the key_identities table; a federation store
// (SocialAccount/LoginOrLink) would satisfy the same interface. Implementations
// must not cache: every lookup hits the underlying store.
type AuthAccountResolver interface {
	// LookupAccount returns the account bound to the key identity, or
	// (nil, nil) when no account is bound to it. An error means the store is
	// unreachable and dispatch must fail closed.
	LookupAccount(ctx context.Context, keyType string, key string) (*models.User, error)

	// BindCredential stores a granted credential for an account with
	// AddKeyIdentity semantics (canonicalization and metadata validation run
	// through the key type's registered handler). A conflict with another
	// account is an error, never a silent merge.
	BindCredential(ctx context.Context, userID uint, keyType string, key string, metadata json.RawMessage) error
}

// KeyIdentitiesResolver is the default AuthAccountResolver: the key_identities
// table behind core.UserService.
type KeyIdentitiesResolver struct {
	users core.UserService
}

// NewKeyIdentitiesResolver builds the default resolver over a UserService.
func NewKeyIdentitiesResolver(users core.UserService) *KeyIdentitiesResolver {
	if users == nil {
		panic("key identities resolver requires a user service")
	}
	return &KeyIdentitiesResolver{users: users}
}

// LookupAccount finds the account bound to a key identity via the
// key_identities table. Returns (nil, nil) when the identity is unbound.
func (r *KeyIdentitiesResolver) LookupAccount(ctx context.Context, keyType string, key string) (*models.User, error) {
	exists, record, err := r.users.KeyIdentityExists(ctx, keyType, key)
	if err != nil {
		return nil, err
	}
	if !exists || record == nil {
		return nil, nil
	}
	ok, user, err := r.users.AccountExists(ctx, record.UserID)
	if err != nil {
		return nil, err
	}
	if !ok || user == nil {
		// The key row outlived its account (should not happen behind the FK);
		// treat as unknown rather than issuing a session for a phantom user.
		return nil, nil
	}
	return user, nil
}

// BindCredential links a granted credential to an account via AddKeyIdentity.
func (r *KeyIdentitiesResolver) BindCredential(ctx context.Context, userID uint, keyType string, key string, metadata json.RawMessage) error {
	return r.users.AddKeyIdentity(ctx, userID, keyType, key, metadata)
}

// AuthSessionIssuer issues sessions through the existing login machinery.
// core.AuthService satisfies it structurally; LoginID authenticates an
// already-verified account without replaying a challenge (the proof was
// verified out of band).
type AuthSessionIssuer interface {
	LoginID(ctx context.Context, id uint, ip string, rememberMe bool) (string, error)
}

// DispatchStatus is the account-side outcome of a completed auth request.
type DispatchStatus string

const (
	// DispatchStatusSessionIssued means a session token was issued for the
	// resolved account (dispatch path 1, or a resolved confirmation).
	DispatchStatusSessionIssued DispatchStatus = "session_issued"
	// DispatchStatusLinked means an unknown identity was linked to the actor's
	// existing account (dispatch path 2); no new session is issued because the
	// actor already holds one.
	DispatchStatusLinked DispatchStatus = "linked"
	// DispatchStatusAwaitingConfirmation means the identity is unknown and no
	// browser session was present: nothing was issued or mutated, and the
	// choice is parked for ResolveConfirmation (dispatch path 3).
	DispatchStatusAwaitingConfirmation DispatchStatus = "awaiting_confirmation"
	// DispatchStatusRejected means the dispatch failed closed. Reason is
	// operator-facing detail; browser-facing surfaces must map it to their own
	// generic error and never surface it verbatim.
	DispatchStatusRejected DispatchStatus = "rejected"
)

// DispatchResult reports what account dispatch decided for one request.
type DispatchResult struct {
	Status DispatchStatus
	// UserID is the resolved account, set for SessionIssued and Linked.
	UserID uint
	// Token is the issued session token, set only for SessionIssued.
	Token string
	// Reason is operator-facing detail on rejection; empty otherwise.
	Reason string
}

// ConfirmationChoice is the user's explicit answer to a parked confirmation.
// CreateNewAccount provisions a new anonymous account for the asserted
// identity; otherwise the credential links to the actor's existing account.
type ConfirmationChoice struct {
	CreateNewAccount bool
}

var (
	// ErrConfirmationNotFound means no unexpired pending confirmation exists
	// for the request ID.
	ErrConfirmationNotFound = errors.New("auth dispatch confirmation not found")
	// ErrChoiceInvalid means the choice cannot be answered as posed:
	// link-to-existing requires an authenticated actor, because an anonymous
	// confirmer must never attach a credential to a guessed account.
	ErrChoiceInvalid = errors.New("auth dispatch confirmation choice invalid")
)

type pendingConfirmation struct {
	identity  AssertedKeyIdentity
	createdAt time.Time
	expiresAt time.Time
}

// Dispatcher turns verified completion state into account outcomes. It is the
// consumer of core's CompletionDispatcher hook: wire Dispatch with a zero
// actor for framework poll-loop dispatch (out-of-band confirmations have no
// browser session there, so unknown identities always park), or call Dispatch
// with the session actor from a route layer that has one.
type Dispatcher struct {
	resolver AuthAccountResolver
	issuer   AuthSessionIssuer
	users    core.UserService
	ttl      time.Duration

	mu      sync.Mutex
	pending map[string]pendingConfirmation
}

// Option configures a Dispatcher.
type Option func(*Dispatcher)

// WithCompletionResolver swaps the account store behind dispatch. The default
// is the key_identities table (KeyIdentitiesResolver); a federation resolver
// (open question Q3) would satisfy AuthAccountResolver instead.
func WithCompletionResolver(resolver AuthAccountResolver) Option {
	return func(d *Dispatcher) {
		if resolver == nil {
			panic("auth dispatch resolver must not be nil")
		}
		d.resolver = resolver
	}
}

// WithPendingTTL overrides how long a parked confirmation stays answerable.
func WithPendingTTL(ttl time.Duration) Option {
	return func(d *Dispatcher) {
		if ttl <= 0 {
			panic("auth dispatch confirmation TTL must be positive")
		}
		d.ttl = ttl
	}
}

// NewDispatcher builds a dispatcher over the default key_identities store.
// users and issuer are required; nil panics, following the manager's
// constructor contract.
func NewDispatcher(users core.UserService, issuer AuthSessionIssuer, opts ...Option) *Dispatcher {
	if users == nil {
		panic("auth dispatch requires a user service")
	}
	if issuer == nil {
		panic("auth dispatch requires a session issuer")
	}
	d := &Dispatcher{
		resolver: NewKeyIdentitiesResolver(users),
		issuer:   issuer,
		users:    users,
		ttl:      pendingTTL,
		pending:  make(map[string]pendingConfirmation),
	}
	for _, opt := range opts {
		opt(d)
	}
	return d
}

// Dispatch decides the account outcome for a completed auth request.
//
// actor carries the authenticated browser session when the caller has one
// (zero value for framework poll-loop dispatch). Only requests in the
// completed status are dispatched: an expired, cancelled, or still-active
// request is unverified state and never yields a session (fail closed).
func (d *Dispatcher) Dispatch(ctx core.Context, req core.AuthRequest, actor DispatchActor) DispatchResult {
	if req.Status != core.AuthRequestStatusCompleted {
		return d.reject(ctx, req.ID, "", "dispatch refused: request not completed",
			fmt.Errorf("request status %q is not completed", req.Status))
	}

	identity, err := DecodeAssertedKeyIdentity(req.AssertedIdentity)
	if err != nil {
		return d.reject(ctx, req.ID, "", "asserted identity unusable", err)
	}

	user, err := d.resolver.LookupAccount(ctx, identity.Type, identity.Key)
	if err != nil {
		return d.reject(ctx, req.ID, identity.Key, "identity lookup failed", err)
	}

	switch {
	case user != nil:
		// Path 1: known binding. Store the granted credential when the flow
		// granted one, then issue a session via the existing login machinery.
		if err := d.bindGranted(ctx, req.ID, identity, user.ID); err != nil {
			return DispatchResult{Status: DispatchStatusRejected, Reason: "credential bind failed"}
		}
		token, err := d.issuer.LoginID(ctx, user.ID, actor.IP, actor.Remember)
		if err != nil {
			return d.reject(ctx, req.ID, identity.Key, "session issuance failed", err)
		}
		d.logAudit(ctx, "session issued for completed auth request",
			zap.String("request_id", req.ID), zap.String("key_type", identity.Type),
			zap.Uint("user_id", user.ID))
		return DispatchResult{Status: DispatchStatusSessionIssued, UserID: user.ID, Token: token}

	case actor.UserID != 0:
		// Path 2: unknown identity, authenticated browser session. Link to the
		// current user with connect-route semantics; no new session is issued.
		if err := d.bindGranted(ctx, req.ID, identity, actor.UserID); err != nil {
			return DispatchResult{Status: DispatchStatusRejected, Reason: "credential bind failed"}
		}
		d.logAudit(ctx, "identity linked to authenticated session account",
			zap.String("request_id", req.ID), zap.String("key_type", identity.Type),
			zap.Uint("user_id", actor.UserID))
		return DispatchResult{Status: DispatchStatusLinked, UserID: actor.UserID}

	default:
		// Path 3: unknown identity, no session. Park the confirmation; issue
		// nothing and mutate nothing until the user chooses.
		d.recordPending(req.ID, identity)
		d.logAudit(ctx, "confirmation required for completed auth request",
			zap.String("request_id", req.ID), zap.String("key_type", identity.Type))
		return DispatchResult{Status: DispatchStatusAwaitingConfirmation}
	}
}

// ResolveConfirmation answers a parked confirmation (dispatch path 3). The
// pending entry is consumed exactly once. CreateNewAccount provisions an
// anonymous account for the asserted identity; linking to an existing account
// requires an authenticated actor, so an anonymous confirmer can never attach
// a credential to a guessed account. A session is issued only after the choice
// has been made and the account state is bound.
func (d *Dispatcher) ResolveConfirmation(ctx core.Context, requestID string, choice ConfirmationChoice, actor DispatchActor) (DispatchResult, error) {
	identity, ok := d.takePending(requestID)
	if !ok {
		return DispatchResult{}, ErrConfirmationNotFound
	}

	if !choice.CreateNewAccount && actor.UserID == 0 {
		d.logDispatchFailure(ctx, "confirmation link choice without authenticated actor",
			zap.String("request_id", requestID), zap.String("key_type", identity.Type))
		return DispatchResult{}, fmt.Errorf("%w: link-to-existing requires an authenticated session", ErrChoiceInvalid)
	}

	if choice.CreateNewAccount {
		return d.resolveCreateNew(ctx, requestID, identity, actor)
	}
	return d.resolveLinkExisting(ctx, requestID, identity, actor)
}

// resolveCreateNew provisions a new anonymous account for an unbound identity,
// marks it usable immediately (there is no mailbox to confirm), binds the
// granted credential, and issues a session. Account creation composes with the
// anon-email squatting guard: only core.WithInternalAnonEmail opts into the
// anon email format, and this dispatcher is the internal producer for
// completed out-of-band flows (PR #1893 composition). Failures roll back a
// freshly created account so nothing orphaned survives; a session-issuance
// failure after binding leaves the account claimable through normal key login,
// as on the same-API verify route.
func (d *Dispatcher) resolveCreateNew(ctx core.Context, requestID string, identity AssertedKeyIdentity, actor DispatchActor) (DispatchResult, error) {
	// A concurrent resolution may already have provisioned and bound the
	// account; fall through to session issuance instead of duplicating it.
	if user, err := d.resolver.LookupAccount(ctx, identity.Type, identity.Key); err != nil {
		d.logDispatchFailure(ctx, "confirmation pre-lookup failed", zap.String("request_id", requestID), zap.Error(err))
		return DispatchResult{}, err
	} else if user != nil {
		return d.issueSession(ctx, requestID, identity, user.ID, actor)
	}

	password, err := generatePassword()
	if err != nil {
		d.logDispatchFailure(ctx, "confirmation password generation failed", zap.String("request_id", requestID), zap.Error(err))
		return DispatchResult{}, err
	}

	user, err := d.users.CreateAccount(ctx, core.AnonEmail(identity.Key), password, false,
		core.WithBootstrapAdmin(false), core.WithInternalAnonEmail(true))
	if err != nil {
		d.logDispatchFailure(ctx, "confirmation account creation failed",
			zap.String("request_id", requestID), zap.String("key_type", identity.Type), zap.Error(err))
		return DispatchResult{}, err
	}

	// rollBack removes the just-created account. Its password is unguessable
	// and its email is not routable, so anything failing from here on leaves
	// an account that no one can ever log into or claim — delete it.
	rollBack := func(err error, msg string) (DispatchResult, error) {
		if derr := d.users.DeleteAccount(ctx, user.ID); derr != nil {
			d.logDispatchFailure(ctx, "failed to delete orphan anon account", zap.Error(derr), zap.Uint("user_id", user.ID))
		}
		d.logDispatchFailure(ctx, msg, zap.String("request_id", requestID), zap.Uint("user_id", user.ID), zap.Error(err))
		return DispatchResult{}, err
	}

	// There is no mailbox to confirm; the account is usable immediately.
	if err := d.users.UpdateAccountInfo(ctx, user.ID, map[string]any{"verified": true}); err != nil {
		return rollBack(fmt.Errorf("mark anon account verified: %w", err), "confirmation verify-mark failed")
	}

	if err := d.bindGranted(ctx, requestID, identity, user.ID); err != nil {
		return rollBack(err, "confirmation credential bind failed")
	}

	d.logAudit(ctx, "account created for completed auth request",
		zap.String("request_id", requestID), zap.String("key_type", identity.Type), zap.Uint("user_id", user.ID))
	return d.issueSession(ctx, requestID, identity, user.ID, actor)
}

// resolveLinkExisting binds the granted credential to the actor's existing
// account and issues a session. Idempotent when the identity already belongs
// to the actor; a conflict with any other account is rejected (no silent
// merge).
func (d *Dispatcher) resolveLinkExisting(ctx core.Context, requestID string, identity AssertedKeyIdentity, actor DispatchActor) (DispatchResult, error) {
	user, err := d.resolver.LookupAccount(ctx, identity.Type, identity.Key)
	if err != nil {
		d.logDispatchFailure(ctx, "confirmation pre-lookup failed", zap.String("request_id", requestID), zap.Error(err))
		return DispatchResult{}, err
	}
	if user != nil && user.ID != actor.UserID {
		d.logDispatchFailure(ctx, "confirmation link conflict: identity bound to another account",
			zap.String("request_id", requestID), zap.Uint("resolved_user_id", user.ID), zap.Uint("actor_user_id", actor.UserID))
		return DispatchResult{}, fmt.Errorf("%w: identity already linked to another account", ErrChoiceInvalid)
	}

	if err := d.bindGranted(ctx, requestID, identity, actor.UserID); err != nil {
		return DispatchResult{}, err
	}

	d.logAudit(ctx, "confirmation linked to existing account",
		zap.String("request_id", requestID), zap.String("key_type", identity.Type), zap.Uint("user_id", actor.UserID))
	return d.issueSession(ctx, requestID, identity, actor.UserID, actor)
}

// issueSession issues a session for an already-bound account and reports it.
func (d *Dispatcher) issueSession(ctx core.Context, requestID string, identity AssertedKeyIdentity, userID uint, actor DispatchActor) (DispatchResult, error) {
	token, err := d.issuer.LoginID(ctx, userID, actor.IP, actor.Remember)
	if err != nil {
		d.logDispatchFailure(ctx, "confirmation session issuance failed",
			zap.String("request_id", requestID), zap.Uint("user_id", userID), zap.Error(err))
		return DispatchResult{}, err
	}
	return DispatchResult{Status: DispatchStatusSessionIssued, UserID: userID, Token: token}, nil
}

// bindGranted stores the flow-granted credential for a user. An empty or
// metadata-less identity grants nothing and binds nothing. A conflict with the
// same account is idempotent success (the row exists); a conflict with another
// account fails closed — no silent merge, ever. Note: core.UserService has no
// key-identity metadata update, so a conflicting bind does not refresh stored
// metadata; it only confirms the credential is already on file.
func (d *Dispatcher) bindGranted(ctx core.Context, requestID string, identity AssertedKeyIdentity, userID uint) error {
	metadata := identity.Metadata
	if len(metadata) == 0 || string(metadata) == "{}" {
		return nil // nothing granted by the flow
	}

	err := d.resolver.BindCredential(ctx, userID, identity.Type, identity.Key, metadata)
	if err == nil {
		return nil
	}

	if acctErr := core.AsAccountError(err); acctErr != nil && acctErr.Key == core.ErrKeyKeyIdentityExists {
		// The row appeared between lookup and bind. Verify it belongs to the
		// same account; anything else is a conflict, not a merge.
		user, lerr := d.resolver.LookupAccount(ctx, identity.Type, identity.Key)
		if lerr != nil {
			d.logDispatchFailure(ctx, "credential bind conflict recheck failed",
				zap.String("request_id", requestID), zap.Uint("user_id", userID), zap.Error(lerr))
			return lerr
		}
		if user != nil && user.ID == userID {
			return nil // already on file for this account; idempotent
		}
		d.logDispatchFailure(ctx, "credential bind conflict: identity bound to another account",
			zap.String("request_id", requestID), zap.Uint("user_id", userID))
		return fmt.Errorf("credential already linked to another account")
	}

	d.logDispatchFailure(ctx, "credential bind failed",
		zap.String("request_id", requestID), zap.Uint("user_id", userID), zap.String("key_type", identity.Type), zap.Error(err))
	return err
}

// recordPending parks an unresolved confirmation choice for a request.
func (d *Dispatcher) recordPending(requestID string, identity AssertedKeyIdentity) {
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	d.pending[requestID] = pendingConfirmation{identity: identity, createdAt: now, expiresAt: now.Add(d.ttl)}
}

// takePending removes and returns a pending confirmation, dropping expired
// entries. The entry is consumed exactly once.
func (d *Dispatcher) takePending(requestID string) (AssertedKeyIdentity, bool) {
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	entry, ok := d.pending[requestID]
	delete(d.pending, requestID)
	if !ok || now.After(entry.expiresAt) {
		return AssertedKeyIdentity{}, false
	}
	return entry.identity, true
}

// SweepExpired drops parked confirmations whose answer window has passed and
// reports how many were reclaimed. Confirm refuses expired or finalized
// requests before consuming a park, so dropping expired entries can never
// strand an answerable confirmation; abandoned parks are otherwise reclaimed
// by nobody, and the public create route makes them trivially triggerable.
func (d *Dispatcher) SweepExpired(now time.Time) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	reclaimed := 0
	for id, entry := range d.pending {
		if now.After(entry.expiresAt) {
			delete(d.pending, id)
			reclaimed++
		}
	}
	return reclaimed
}

func (d *Dispatcher) reject(ctx core.Context, requestID string, key string, reason string, err error) DispatchResult {
	d.logDispatchFailure(ctx, reason,
		zap.String("request_id", requestID), zap.String("key", key), zap.Error(err))
	return DispatchResult{Status: DispatchStatusRejected, Reason: reason}
}

// logAudit/logDispatchFailure are nil-safe, following the dash handler's
// logAudit/logVerifyFailure convention and the manager's nil-safe logging: a
// missing logger must never turn dispatch bookkeeping into a panic. Detail
// goes to operators only; DispatchResult.Reason stays generic.
func (d *Dispatcher) logAudit(ctx core.Context, msg string, fields ...zap.Field) {
	if ctx == nil || ctx.Logger() == nil {
		return
	}
	ctx.Logger().Info("auth dispatch: "+msg, fields...)
}

func (d *Dispatcher) logDispatchFailure(ctx core.Context, msg string, fields ...zap.Field) {
	if ctx == nil || ctx.Logger() == nil {
		return
	}
	ctx.Logger().Error("auth dispatch: "+msg, fields...)
}

// generatePassword returns an unguessable password for a newly provisioned
// anonymous account. It is never stored in plaintext; CreateAccount hashes it,
// and no one can ever use it (the account has no mailbox and logs in through
// the key identity).
func generatePassword() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate dispatch password: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Compile-time assurance that the default resolver satisfies the seam, and
// that core.AuthService satisfies AuthSessionIssuer structurally: route layers
// wire it in without a cast.
var (
	_ AuthAccountResolver = (*KeyIdentitiesResolver)(nil)
	_ AuthSessionIssuer   = core.AuthService(nil)
)
