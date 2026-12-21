package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"go.lumeweb.com/portal-plugin-dashboard/internal"
	authrequest "go.lumeweb.com/portal-plugin-dashboard/internal/service/authrequest"
	"go.lumeweb.com/portal/core"
	coreTesting "go.lumeweb.com/portal/core/testing"
	"go.lumeweb.com/portal/db/models"
	"gorm.io/gorm"
)

// These tests drive the auth-request lifecycle surface (create/poll/cancel/
// confirm) through the test harness. The auth request service is registered
// per-test via WithServiceFactory; requests go through ctx.Router() with the
// dashboard API subdomain as Host. Wire-format mirrors below assert the public
// contract, not handler internals.

const (
	wireChoiceCreateNewAccount = "create_new_account"
	wireChoiceLinkExisting     = "link_existing"
)

// lifecycleFlow is a controllable core.AuthFlow: outcome "" never reaches a
// terminal state; a set outcome completes on the next manager poll tick.
type lifecycleFlow struct {
	flowType string
	outcome  string
}

func (f *lifecycleFlow) Type() string { return f.flowType }

func (f *lifecycleFlow) Create(core.Context, map[string]any) (json.RawMessage, time.Time, error) {
	return json.RawMessage(`{"nonce":"n","message":"m"}`), time.Time{}, nil
}

func (f *lifecycleFlow) Poll(core.Context, string) (string, error) { return f.outcome, nil }

func (f *lifecycleFlow) TerminalOutcomes() []string {
	if f.outcome == "" {
		return nil
	}
	return []string{f.outcome}
}

var _ core.AuthFlow = (*lifecycleFlow)(nil)

type lifecycleCreateResp struct {
	ID              string          `json:"id"`
	CapabilityToken string          `json:"capability_token"`
	Type            string          `json:"type"`
	Status          string          `json:"status"`
	Presentation    json.RawMessage `json:"presentation,omitempty"`
	ExpiresAt       time.Time       `json:"expires_at"`
}

type lifecyclePollResp struct {
	ID        string                 `json:"id"`
	Type      string                 `json:"type"`
	Status    string                 `json:"status"`
	CreatedAt time.Time              `json:"created_at"`
	ExpiresAt time.Time              `json:"expires_at"`
	Outcome   string                 `json:"outcome,omitempty"`
	Account   *lifecycleAccountBlock `json:"account,omitempty"`
}

type lifecycleAccountBlock struct {
	Status string `json:"status"`
	UserID uint   `json:"user_id,omitempty"`
	Token  string `json:"token,omitempty"`
}

func doLifecycleJSON(tb coreTesting.TB, ctx coreTesting.TestContext, method, path string, body any, host string, headers map[string]string) *httptest.ResponseRecorder {
	tb.Helper()
	var buf []byte
	if body != nil {
		buf = mustMarshal(tb, body)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(buf))
	req.Host = host
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if buf != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	ctx.Router().ServeHTTP(w, req)
	return w
}

func mustMarshal(tb coreTesting.TB, v any) []byte {
	tb.Helper()
	b, err := json.Marshal(v)
	require.NoError(tb, err)
	return b
}

func lifecycleHost(ctx coreTesting.TestContext) string {
	httpSvc := core.GetService[core.HTTPService](ctx, core.HTTP_SERVICE)
	return httpSvc.APISubdomain(internal.PLUGIN_NAME, false)
}

// authCookie returns the auth cookie set on a response, or nil when the
// response delivered no session.
func authCookie(w *httptest.ResponseRecorder) *http.Cookie {
	for _, ck := range w.Result().Cookies() {
		if ck.Name == core.AUTH_COOKIE_NAME {
			return ck
		}
	}
	return nil
}

func createLifecycleRequest(tb coreTesting.TB, ctx coreTesting.TestContext, host string, body any) lifecycleCreateResp {
	tb.Helper()
	w := doLifecycleJSON(tb, ctx, http.MethodPost, "/api/auth/requests", body, host, nil)
	require.Equal(tb, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	var created lifecycleCreateResp
	require.NoError(tb, json.Unmarshal(w.Body.Bytes(), &created))
	require.NotEmpty(tb, created.ID)
	require.NotEmpty(tb, created.CapabilityToken)
	return created
}

func TestAuthRequestLifecycle_CreateAndPollPending(t *testing.T) {
	coreTesting.RunTestCase(t, func(tb coreTesting.TB, ctx coreTesting.TestContext) {
		core.RegisterAuthFlow("lifecycle-basic", &lifecycleFlow{flowType: "lifecycle-basic"})
		host := lifecycleHost(ctx)

		w := doLifecycleJSON(tb, ctx, http.MethodPost, "/api/auth/requests",
			map[string]any{"type": "lifecycle-basic"}, host, nil)
		require.Equal(tb, http.StatusCreated, w.Code, "body: %s", w.Body.String())
		assert.Nil(tb, authCookie(w), "create must not deliver a session cookie")

		var created lifecycleCreateResp
		require.NoError(tb, json.Unmarshal(w.Body.Bytes(), &created))
		require.NotEmpty(tb, created.ID)
		require.NotEmpty(tb, created.CapabilityToken)
		assert.Equal(tb, "lifecycle-basic", created.Type)
		assert.Equal(tb, string(core.AuthRequestStatusPending), created.Status)
		assert.JSONEq(tb, `{"nonce":"n","message":"m"}`, string(created.Presentation),
			"the flow's presentation is forwarded verbatim")

		// Poll with the capability token: pending, no account block, no cookie.
		w = doLifecycleJSON(tb, ctx, http.MethodGet, "/api/auth/requests/"+created.ID+"?token="+created.CapabilityToken, nil, host, nil)
		require.Equal(tb, http.StatusOK, w.Code, "body: %s", w.Body.String())
		var polled lifecyclePollResp
		require.NoError(tb, json.Unmarshal(w.Body.Bytes(), &polled))
		assert.Equal(tb, created.ID, polled.ID)
		assert.Equal(tb, string(core.AuthRequestStatusPending), polled.Status)
		assert.Nil(tb, polled.Account)
		assert.Nil(tb, authCookie(w), "pending polls must not deliver a session cookie")

		// Wrong token: indistinguishable from missing.
		w = doLifecycleJSON(tb, ctx, http.MethodGet, "/api/auth/requests/"+created.ID+"?token=not-the-capability-token", nil, host, nil)
		assert.Equal(tb, http.StatusNotFound, w.Code)
		assert.NotContains(tb, w.Body.String(), created.CapabilityToken)

		// Unknown ID with the caller's own token: also not-found.
		w = doLifecycleJSON(tb, ctx, http.MethodGet, "/api/auth/requests/req-unknown?token="+created.CapabilityToken, nil, host, nil)
		assert.Equal(tb, http.StatusNotFound, w.Code)

		// Missing token.
		w = doLifecycleJSON(tb, ctx, http.MethodGet, "/api/auth/requests/"+created.ID, nil, host, nil)
		assert.Equal(tb, http.StatusBadRequest, w.Code)
	})
}

func TestAuthRequestLifecycle_CreateInvalid(t *testing.T) {
	coreTesting.RunTestCase(t, func(tb coreTesting.TB, ctx coreTesting.TestContext) {
		core.RegisterAuthFlow("lifecycle-invalid", &lifecycleFlow{flowType: "lifecycle-invalid"})
		host := lifecycleHost(ctx)

		// Missing type.
		w := doLifecycleJSON(tb, ctx, http.MethodPost, "/api/auth/requests", map[string]any{}, host, nil)
		assert.NotEqual(tb, http.StatusCreated, w.Code)

		// Unknown flow type: generic rejection, the requested type is not echoed.
		w = doLifecycleJSON(tb, ctx, http.MethodPost, "/api/auth/requests",
			map[string]any{"type": "no-such-flow"}, host, nil)
		assert.Equal(tb, http.StatusBadRequest, w.Code, "body: %s", w.Body.String())
		assert.NotContains(tb, w.Body.String(), "no-such-flow")

		// Malformed JSON.
		req := httptest.NewRequest(http.MethodPost, "/api/auth/requests", bytes.NewReader([]byte("{not json")))
		req.Host = host
		req.Header.Set("Content-Type", "application/json")
		w = httptest.NewRecorder()
		ctx.Router().ServeHTTP(w, req)
		assert.Equal(tb, http.StatusBadRequest, w.Code)
	})
}

func TestAuthRequestLifecycle_CancelScoped(t *testing.T) {
	coreTesting.RunTestCase(t, func(tb coreTesting.TB, ctx coreTesting.TestContext) {
		core.RegisterAuthFlow("lifecycle-cancel", &lifecycleFlow{flowType: "lifecycle-cancel"})
		host := lifecycleHost(ctx)

		created := createLifecycleRequest(tb, ctx, host, map[string]any{"type": "lifecycle-cancel"})

		// Wrong token: scope denial maps to not-found.
		w := doLifecycleJSON(tb, ctx, http.MethodPost, "/api/auth/requests/"+created.ID+"/cancel",
			map[string]any{"capability_token": "wrong-token"}, host, nil)
		assert.Equal(tb, http.StatusNotFound, w.Code)

		// Missing body token.
		w = doLifecycleJSON(tb, ctx, http.MethodPost, "/api/auth/requests/"+created.ID+"/cancel",
			map[string]any{}, host, nil)
		assert.NotEqual(tb, http.StatusOK, w.Code)

		// Correct token cancels; the response carries no body.
		w = doLifecycleJSON(tb, ctx, http.MethodPost, "/api/auth/requests/"+created.ID+"/cancel",
			map[string]any{"capability_token": created.CapabilityToken}, host, nil)
		require.Equal(tb, http.StatusOK, w.Code, "body: %s", w.Body.String())
		assert.Nil(tb, authCookie(w), "cancel must not deliver a session cookie")

		// The request is readable as cancelled by its holder.
		w = doLifecycleJSON(tb, ctx, http.MethodGet, "/api/auth/requests/"+created.ID+"?token="+created.CapabilityToken, nil, host, nil)
		require.Equal(tb, http.StatusOK, w.Code)
		var polled lifecyclePollResp
		require.NoError(tb, json.Unmarshal(w.Body.Bytes(), &polled))
		assert.Equal(tb, string(core.AuthRequestStatusCancelled), polled.Status)

		// A cancelled request can never be confirmed.
		w = doLifecycleJSON(tb, ctx, http.MethodPost, "/api/auth/requests/"+created.ID+"/confirm",
			map[string]any{"capability_token": created.CapabilityToken, "choice": wireChoiceCreateNewAccount}, host, nil)
		assert.Equal(tb, http.StatusConflict, w.Code, "body: %s", w.Body.String())
	})
}

func TestAuthRequestLifecycle_ConfirmScopeAndValidation(t *testing.T) {
	coreTesting.RunTestCase(t, func(tb coreTesting.TB, ctx coreTesting.TestContext) {
		core.RegisterAuthFlow("lifecycle-confirm", &lifecycleFlow{flowType: "lifecycle-confirm"})
		host := lifecycleHost(ctx)

		created := createLifecycleRequest(tb, ctx, host, map[string]any{"type": "lifecycle-confirm"})

		// Wrong token: scope denial before anything else; no session delivered.
		w := doLifecycleJSON(tb, ctx, http.MethodPost, "/api/auth/requests/"+created.ID+"/confirm",
			map[string]any{"capability_token": "wrong-token", "choice": wireChoiceCreateNewAccount}, host, nil)
		assert.Equal(tb, http.StatusNotFound, w.Code)
		assert.Nil(tb, authCookie(w), "denied confirmations deliver no session")

		// Unknown choice: rejected at the transport boundary.
		w = doLifecycleJSON(tb, ctx, http.MethodPost, "/api/auth/requests/"+created.ID+"/confirm",
			map[string]any{"capability_token": created.CapabilityToken, "choice": "bogus"}, host, nil)
		assert.Equal(tb, http.StatusBadRequest, w.Code, "body: %s", w.Body.String())

		// Missing choice.
		w = doLifecycleJSON(tb, ctx, http.MethodPost, "/api/auth/requests/"+created.ID+"/confirm",
			map[string]any{"capability_token": created.CapabilityToken}, host, nil)
		assert.NotEqual(tb, http.StatusOK, w.Code)

		// A request that never completed parks nothing: no confirmation to answer.
		w = doLifecycleJSON(tb, ctx, http.MethodPost, "/api/auth/requests/"+created.ID+"/confirm",
			map[string]any{"capability_token": created.CapabilityToken, "choice": wireChoiceCreateNewAccount}, host, nil)
		assert.Equal(tb, http.StatusNotFound, w.Code, "body: %s", w.Body.String())
	})
}

// TestAuthRequestLifecycle_CreateNewEndToEnd drives the whole stack: create
// with a reserved asserted identity, wait for the manager's poll loop to
// complete the request (dispatch parks a confirmation for the unknown
// identity), then confirm create-new-account over HTTP and receive the issued
// session token plus the auth cookie.
func TestAuthRequestLifecycle_CreateNewEndToEnd(t *testing.T) {
	coreTesting.RunTestCase(t, func(tb coreTesting.TB, ctx coreTesting.TestContext) {
		core.RegisterAuthFlow("lifecycle-e2e", &lifecycleFlow{flowType: "lifecycle-e2e", outcome: "verified"})
		host := lifecycleHost(ctx)

		userSvc := core.GetService[*coreTesting.MockUserService](ctx, core.USER_SERVICE)
		authSvc := core.GetService[*coreTesting.MockAuthService](ctx, core.AUTH_SERVICE)

		const key = "e2e-key"
		anonUser := &models.User{Model: gorm.Model{ID: 42}, Email: core.AnonEmail(key)}

		// Dispatch lookup + create-new pre-lookup.
		userSvc.EXPECT().KeyIdentityExists(mock.Anything, "test", key).Return(false, nil, nil).Twice()
		userSvc.EXPECT().CreateAccount(
			mock.Anything, core.AnonEmail(key), mock.Anything, false, mock.Anything, mock.Anything,
		).Return(anonUser, nil).Once()
		userSvc.EXPECT().UpdateAccountInfo(mock.Anything, uint(42), mock.Anything).Return(nil).Once()
		userSvc.EXPECT().AddKeyIdentity(mock.Anything, uint(42), "test", key, mock.Anything).Return(nil).Once()
		sessionTok, err := coreTesting.NewJWTHelper(ctx).CreateLoginToken(42)
		require.NoError(tb, err)
		authSvc.EXPECT().LoginID(mock.Anything, uint(42), mock.Anything, false).Return(sessionTok, nil).Once()

		created := createLifecycleRequest(tb, ctx, host, map[string]any{
			"type": "lifecycle-e2e",
			"options": map[string]any{
				core.AuthOptAssertedIdentity: map[string]any{
					"type":     "test",
					"key":      key,
					"metadata": map[string]any{"provider": "test"},
				},
			},
		})

		// Wait for the poll loop to complete the request and park the
		// confirmation (unknown identity, no session).
		awaitPark(tb, ctx, host, created)

		// Confirm create-new-account: session issued, token delivered, cookie set.
		w := doLifecycleJSON(tb, ctx, http.MethodPost, "/api/auth/requests/"+created.ID+"/confirm",
			map[string]any{"capability_token": created.CapabilityToken, "choice": wireChoiceCreateNewAccount}, host, nil)
		require.Equal(tb, http.StatusOK, w.Code, "body: %s", w.Body.String())
		var outcome lifecycleAccountBlock
		require.NoError(tb, json.Unmarshal(w.Body.Bytes(), &outcome))
		assert.Equal(tb, string(authrequest.DispatchStatusSessionIssued), outcome.Status)
		assert.Equal(tb, uint(42), outcome.UserID)
		assert.Equal(tb, sessionTok, outcome.Token)

		ck := authCookie(w)
		require.NotNil(tb, ck, "session issuance must set the auth cookie")
		assert.True(tb, ck.HttpOnly)
		assert.Equal(tb, "/", ck.Path)
		assert.Equal(tb, http.SameSiteStrictMode, ck.SameSite)
		assert.False(tb, ck.Expires.IsZero())

		// The same outcome is delivered to later polls by the token holder.
		w = doLifecycleJSON(tb, ctx, http.MethodGet, "/api/auth/requests/"+created.ID+"?token="+created.CapabilityToken, nil, host, nil)
		require.Equal(tb, http.StatusOK, w.Code)
		var final lifecyclePollResp
		require.NoError(tb, json.Unmarshal(w.Body.Bytes(), &final))
		require.NotNil(tb, final.Account)
		assert.Equal(tb, string(authrequest.DispatchStatusSessionIssued), final.Account.Status)
		assert.Equal(tb, sessionTok, final.Account.Token)
	})
}

// TestAuthRequestLifecycle_AuthenticatedLinkEndToEnd confirms a parked
// confirmation as an authenticated browser: link_existing binds the granted
// credential to the session's account and issues a session for the confirmer.
func TestAuthRequestLifecycle_AuthenticatedLinkEndToEnd(t *testing.T) {
	coreTesting.RunTestCase(t, func(tb coreTesting.TB, ctx coreTesting.TestContext) {
		core.RegisterAuthFlow("lifecycle-link", &lifecycleFlow{flowType: "lifecycle-link", outcome: "verified"})
		host := lifecycleHost(ctx)

		userSvc := core.GetService[*coreTesting.MockUserService](ctx, core.USER_SERVICE)
		authSvc := core.GetService[*coreTesting.MockAuthService](ctx, core.AUTH_SERVICE)

		const key = "link-key"
		// Three lookups: dispatch for each request, plus the confirm pre-lookup.
		userSvc.EXPECT().KeyIdentityExists(mock.Anything, "test", key).Return(false, nil, nil).Times(3)
		userSvc.EXPECT().AddKeyIdentity(mock.Anything, uint(7), "test", key, mock.Anything).Return(nil).Once()
		sessionTok, err := coreTesting.NewJWTHelper(ctx).CreateLoginToken(7)
		require.NoError(tb, err)
		authSvc.EXPECT().LoginID(mock.Anything, uint(7), mock.Anything, false).Return(sessionTok, nil).Once()

		identityOpts := map[string]any{
			"type": "lifecycle-link",
			"options": map[string]any{
				core.AuthOptAssertedIdentity: map[string]any{
					"type":     "test",
					"key":      key,
					"metadata": map[string]any{"provider": "test"},
				},
			},
		}

		// Anonymous link_existing is rejected: an anonymous confirmer must never
		// attach a credential to a guessed account. The rejected choice consumes
		// the parked entry (framework semantics), so this request gets its own.
		anonymousReq := createLifecycleRequest(tb, ctx, host, identityOpts)
		awaitPark(tb, ctx, host, anonymousReq)

		w := doLifecycleJSON(tb, ctx, http.MethodPost, "/api/auth/requests/"+anonymousReq.ID+"/confirm",
			map[string]any{"capability_token": anonymousReq.CapabilityToken, "choice": wireChoiceLinkExisting}, host, nil)
		assert.Equal(tb, http.StatusForbidden, w.Code, "body: %s", w.Body.String())
		assert.Nil(tb, authCookie(w), "a rejected choice delivers no session")

		// Authenticated confirm on a fresh request: the session's account receives
		// the credential and a session for the confirmer.
		created := createLifecycleRequest(tb, ctx, host, identityOpts)
		awaitPark(tb, ctx, host, created)

		token := CreateTestLoginToken(tb, ctx, "7")
		w = doLifecycleJSON(tb, ctx, http.MethodPost, "/api/auth/requests/"+created.ID+"/confirm",
			map[string]any{"capability_token": created.CapabilityToken, "choice": wireChoiceLinkExisting}, host,
			map[string]string{"Authorization": "Bearer " + token})
		require.Equal(tb, http.StatusOK, w.Code, "body: %s", w.Body.String())
		var outcome lifecycleAccountBlock
		require.NoError(tb, json.Unmarshal(w.Body.Bytes(), &outcome))
		assert.Equal(tb, string(authrequest.DispatchStatusSessionIssued), outcome.Status)
		assert.Equal(tb, uint(7), outcome.UserID)
		assert.Equal(tb, sessionTok, outcome.Token)

		ck := authCookie(w)
		require.NotNil(tb, ck, "session issuance must set the auth cookie")
		assert.True(tb, ck.HttpOnly)
	})
}

// awaitPark polls until the manager's poll loop has completed the request and
// dispatch parked a confirmation (unknown identity, no session).
func awaitPark(tb coreTesting.TB, ctx coreTesting.TestContext, host string, created lifecycleCreateResp) {
	tb.Helper()
	var polled lifecyclePollResp
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		w := doLifecycleJSON(tb, ctx, http.MethodGet, "/api/auth/requests/"+created.ID+"?token="+created.CapabilityToken, nil, host, nil)
		require.Equal(tb, http.StatusOK, w.Code)
		require.NoError(tb, json.Unmarshal(w.Body.Bytes(), &polled))
		if polled.Status == string(core.AuthRequestStatusCompleted) && polled.Account != nil {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	require.Equal(tb, string(core.AuthRequestStatusCompleted), polled.Status, "request never completed")
	require.NotNil(tb, polled.Account)
	assert.Equal(tb, string(authrequest.DispatchStatusAwaitingConfirmation), polled.Account.Status)
	assert.Empty(tb, polled.Account.Token, "no session before confirmation")
}
