package api

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"go.lumeweb.com/portal-middleware/auth/jwt"
	mcontext "go.lumeweb.com/portal-middleware/context"
	"go.lumeweb.com/portal-plugin-dashboard/internal"
	"go.lumeweb.com/portal/core"
	coreTesting "go.lumeweb.com/portal/core/testing"
	"go.lumeweb.com/portal/db/models"
	"gorm.io/gorm"
)

// rememberMeTTL returns the remember-me window as the Portal auth service reads
// it: RememberMeTTL is a number of days.
func rememberMeTTL(ctx coreTesting.TestContext) time.Duration {
	return time.Duration(ctx.Config().Config().Core.Account.RememberMeTTL) * 24 * time.Hour
}

// loginToken issues a login token with an explicit lifetime.
func loginToken(tb coreTesting.TB, ctx coreTesting.TestContext, ttl time.Duration) string {
	token, err := jwt.CreateToken(
		ctx.Config().Config().Core.Identity.PrivateKey(),
		ctx.Config().Config().Core.Domain,
		"1",
		jwt.PurposeLogin,
		ttl,
	)
	require.NoError(tb, err, "Failed to generate test JWT")
	return token
}

// authCookieExpiry drives the auth-complete hop and returns the expiry of the
// auth cookie it sets for the login token. The middleware normally populates the
// user id and auth token, so they are seeded directly here.
func authCookieExpiry(tb coreTesting.TB, ctx coreTesting.TestContext, token string, remember bool) time.Time {
	api := core.GetAPI(internal.PLUGIN_NAME).(*API)

	query := url.Values{}
	query.Set(core.AUTH_COOKIE_NAME, token)
	req := httptest.NewRequest(http.MethodGet, "/api/auth/complete?"+query.Encode(), nil)
	if remember {
		req.AddCookie(&http.Cookie{Name: RememberMeCookie, Value: "true"})
	}

	w := httptest.NewRecorder()
	c := echo.New().NewContext(req, w)
	c.Set(string(mcontext.UserIDKey), uint(1))
	c.Set(string(mcontext.AuthTokenKey), token)

	require.NoError(tb, api.rootAuthComplete(c))
	require.Equal(tb, http.StatusOK, w.Code)

	for _, cookie := range w.Result().Cookies() {
		if cookie.Name != core.AUTH_COOKIE_NAME {
			continue
		}
		claims, err := jwt.DecodeToken(cookie.Value, &jwt.RegisteredClaims{})
		require.NoError(tb, err, "failed to decode auth cookie")
		exp, err := claims.GetExpirationTime()
		require.NoError(tb, err)
		require.NotNil(tb, exp)
		return exp.Time
	}

	tb.Fatalf("no %s cookie in auth complete response", core.AUTH_COOKIE_NAME)
	return time.Time{}
}

// TestAuthComplete_RememberMeKeepsSessionLifetime covers the regression where the
// remember-me TTL configured in days was applied as seconds, replacing the
// 30-day login token with one that expired 30 seconds later.
func TestAuthComplete_RememberMeKeepsSessionLifetime(t *testing.T) {
	coreTesting.RunTestCase(t, func(tb coreTesting.TB, ctx coreTesting.TestContext) {
		userSvc := core.GetService[*coreTesting.MockUserService](ctx, core.USER_SERVICE)
		mockUser := &models.User{Model: gorm.Model{ID: 1}, Email: "user@example.com"}
		userSvc.EXPECT().AccountExists(mock.Anything, uint(1)).Return(true, mockUser, nil).Once()

		ttl := rememberMeTTL(ctx)
		expiry := authCookieExpiry(tb, ctx, loginToken(tb, ctx, ttl), true)

		// The cookie must keep (most of) the token lifetime, not the raw
		// RememberMeTTL value reinterpreted as seconds.
		require.WithinDuration(tb, time.Now().Add(ttl), expiry, time.Minute)
	})
}

// TestAuthComplete_RememberMeCapsLongerToken covers the cap itself: a remember-me
// login holding a token that outlives the configured window must still get a
// cookie bounded by that window.
func TestAuthComplete_RememberMeCapsLongerToken(t *testing.T) {
	coreTesting.RunTestCase(t, func(tb coreTesting.TB, ctx coreTesting.TestContext) {
		userSvc := core.GetService[*coreTesting.MockUserService](ctx, core.USER_SERVICE)
		mockUser := &models.User{Model: gorm.Model{ID: 1}, Email: "user@example.com"}
		userSvc.EXPECT().AccountExists(mock.Anything, uint(1)).Return(true, mockUser, nil).Once()

		ttl := rememberMeTTL(ctx)
		expiry := authCookieExpiry(tb, ctx, loginToken(tb, ctx, ttl+60*24*time.Hour), true)

		require.WithinDuration(tb, time.Now().Add(ttl), expiry, time.Minute)
	})
}

// TestAuthComplete_RememberMeUsesConfiguredWindow pins the cap to a non-default
// configuration value, so a hardcoded 30-day window cannot pass.
func TestAuthComplete_RememberMeUsesConfiguredWindow(t *testing.T) {
	coreTesting.RunTestCase(t, func(tb coreTesting.TB, ctx coreTesting.TestContext) {
		userSvc := core.GetService[*coreTesting.MockUserService](ctx, core.USER_SERVICE)
		mockUser := &models.User{Model: gorm.Model{ID: 1}, Email: "user@example.com"}
		userSvc.EXPECT().AccountExists(mock.Anything, uint(1)).Return(true, mockUser, nil).Once()

		window := 7 * 24 * time.Hour
		require.Equal(tb, window, rememberMeTTL(ctx), "remember me ttl override was not applied")

		expiry := authCookieExpiry(tb, ctx, loginToken(tb, ctx, 60*24*time.Hour), true)

		require.WithinDuration(tb, time.Now().Add(window), expiry, time.Minute)
	}, coreTesting.WithConfig("core.account.remember_me_ttl", 7))
}

// TestAuthComplete_RememberMeKeepsShorterToken pins the other side of the cap: a
// remember-me token that expires inside the configured window keeps its own
// lifetime instead of being extended to the window.
func TestAuthComplete_RememberMeKeepsShorterToken(t *testing.T) {
	coreTesting.RunTestCase(t, func(tb coreTesting.TB, ctx coreTesting.TestContext) {
		userSvc := core.GetService[*coreTesting.MockUserService](ctx, core.USER_SERVICE)
		mockUser := &models.User{Model: gorm.Model{ID: 1}, Email: "user@example.com"}
		userSvc.EXPECT().AccountExists(mock.Anything, uint(1)).Return(true, mockUser, nil).Once()

		tokenLifetime := 12 * time.Hour
		expiry := authCookieExpiry(tb, ctx, loginToken(tb, ctx, tokenLifetime), true)

		require.WithinDuration(tb, time.Now().Add(tokenLifetime), expiry, time.Minute)
	})
}

// TestRememberMeFlagCookieLifetime ensures the remember-me flag survives long
// enough to be read at /api/auth/complete and after an OTP challenge.
func TestRememberMeFlagCookieLifetime(t *testing.T) {
	coreTesting.RunTestCase(t, func(tb coreTesting.TB, ctx coreTesting.TestContext) {
		api := core.GetAPI(internal.PLUGIN_NAME).(*API)
		ttl := rememberMeTTL(ctx)

		w := httptest.NewRecorder()
		e := echo.New()
		c := e.NewContext(httptest.NewRequest(http.MethodPost, "/", nil), w)
		api.storeRememberFlagInCookie(c, true)

		var found bool
		for _, cookie := range w.Result().Cookies() {
			if cookie.Name != RememberMeCookie {
				continue
			}
			found = true
			require.WithinDuration(tb, time.Now().Add(ttl), cookie.Expires, time.Minute)
		}
		require.True(tb, found, "remember-me cookie was not set")
	})
}
