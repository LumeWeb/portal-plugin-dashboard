package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/labstack/echo/v4"
	"go.lumeweb.com/httputil"
	mcontext "go.lumeweb.com/portal-middleware/context"
	"go.lumeweb.com/portal-plugin-dashboard/internal/api/dto"
	authrequest "go.lumeweb.com/portal-plugin-dashboard/internal/service/authrequest"
	router "go.lumeweb.com/portal-router"
	"go.lumeweb.com/portal/core"
	"go.uber.org/zap"
)

// authFlowProofIngester is the plugin-agnostic contract for accepting a
// submitted proof into a pending auth request. core.AuthFlow deliberately does
// not declare IngestProof — flows report completion through Poll — so surfaces
// that accept proofs assert this interface structurally, mirroring how
// consumers resolve handlers from core registries without importing plugin
// code. Any flow registered under the request's key type satisfies it.
type authFlowProofIngester interface {
	IngestProof(ctx core.Context, requestID string, key string, metadata json.RawMessage, proof []byte) error
}

// maxAuthRequestMetadataBytes bounds caller-supplied proof metadata at the
// transport boundary after decoding, so a single submission cannot bloat
// request handling or downstream storage. The cap is deliberately generous:
// metadata is opaque flow data and the dashboard never interprets it.
const maxAuthRequestMetadataBytes = 8 * 1024

// normalizeProofMetadata applies transport-level bounds only, agnostically:
// absent or explicit JSON null become {}, and anything else must be valid JSON
// within the cap. Shape, meaning, and any flow-specific rules belong to the
// resolved flow — the dashboard holds no knowledge of them.
func normalizeProofMetadata(raw json.RawMessage) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return json.RawMessage(`{}`), nil
	}
	if len(trimmed) > maxAuthRequestMetadataBytes {
		return nil, fmt.Errorf("auth request metadata exceeds %d bytes", maxAuthRequestMetadataBytes)
	}
	if !json.Valid(trimmed) {
		return nil, fmt.Errorf("auth request metadata is not valid JSON")
	}
	return trimmed, nil
}

// Confirmation choice strings on the wire. create_new_account provisions a
// new anonymous account for an unbound verified identity; link_existing binds
// it to the caller's authenticated session account.
const (
	authChoiceCreateNewAccount = "create_new_account"
	authChoiceLinkExisting     = "link_existing"
)

// buildAuthRequestRoutes registers the agnostic auth request surface: the
// proof ingestion route plus the lifecycle routes (create, poll, cancel,
// confirm). All four are public on this subdomain — create and poll are
// scoped by the unguessable id and capability token, cancel by its body token,
// and confirm by optional auth (an authenticated browser contributes its
// session as the dispatch actor; anonymous callers may still choose
// create-new-account). The service is resolved at startup; routes fail closed
// while it is unavailable.
func (a *API) buildAuthRequestRoutes(optionalAuthMw echo.MiddlewareFunc) []router.Route {
	return []router.Route{
		router.NewRoute(http.MethodPost, "/api/auth/requests/:id/proof", a.authRequestProof,
			router.WithSwaggerOptions(
				router.WithSummary("Submit Auth Request Proof"),
				router.WithDescription("Submits the signed challenge proof for a pending auth request. The flow is resolved from the core registry by key_type and verification is delegated entirely to it; on success the verified result is recorded so the framework poll loop can complete the request. Any failure leaves the request incomplete (fail closed) and returns a generic error — details go to operator logs only."),
				router.WithPathParam("id", "The auth request identifier", ""),
				router.WithRequestBody(dto.AuthRequestProofRequest{}, "Proof submission", true),
				router.WithSuccessResponse(http.StatusOK, "Proof accepted for verification",
					router.WithJSONContent(dto.AuthRequestProofResponse{}),
				),
				router.WithErrorResponses(router.DefineSwaggerErrorResponses(
					router.DefineSwaggerErrorResponse(http.StatusBadRequest, "Invalid request, unsupported key type, or proof rejected"),
					router.DefineSwaggerErrorResponse(http.StatusInternalServerError, "Internal server error"),
				)),
			),
			router.WithAccess(""),
		),
		router.NewRoute(http.MethodPost, "/api/auth/requests", a.authRequestCreate,
			router.WithSwaggerOptions(
				router.WithSummary("Create Auth Request"),
				router.WithDescription("Starts an out-of-band auth request of the given flow type and returns the capability token that scopes polling, cancellation, and confirmation to this caller. The token must be kept by the client; it is not recoverable server-side. Flow options are validated by the resolved flow."),
				router.WithRequestBody(dto.AuthRequestCreateRequest{}, "Auth request creation", true),
				router.WithSuccessResponse(http.StatusCreated, "Auth request created",
					router.WithJSONContent(dto.AuthRequestCreateResponse{}),
				),
				router.WithErrorResponses(router.DefineSwaggerErrorResponses(
					router.DefineSwaggerErrorResponse(http.StatusBadRequest, "Invalid request or unknown auth flow"),
					router.DefineSwaggerErrorResponse(http.StatusInternalServerError, "Internal server error"),
				)),
			),
			router.WithAccess(""),
		),
		router.NewRoute(http.MethodGet, "/api/auth/requests/:id", a.authRequestPoll,
			router.WithSwaggerOptions(
				router.WithSummary("Poll Auth Request"),
				router.WithDescription("Reads an auth request and reports the account-dispatch outcome once completed. Scoped by the ?token query parameter (the capability token from creation); scope denials are indistinguishable from missing requests. When dispatch issued a session, the response carries it in the account block and sets the auth cookie."),
				router.WithPathParam("id", "The auth request identifier", ""),
				router.WithSuccessResponse(http.StatusOK, "Auth request state",
					router.WithJSONContent(dto.AuthRequestPollResponse{}),
				),
				router.WithErrorResponses(router.DefineSwaggerErrorResponses(
					router.DefineSwaggerErrorResponse(http.StatusBadRequest, "Missing capability token"),
					router.DefineSwaggerErrorResponse(http.StatusNotFound, "Auth request not found or scope denied"),
					router.DefineSwaggerErrorResponse(http.StatusInternalServerError, "Internal server error"),
				)),
			),
			router.WithAccess(""),
		),
		router.NewRoute(http.MethodPost, "/api/auth/requests/:id/cancel", a.authRequestCancel,
			router.WithSwaggerOptions(
				router.WithSummary("Cancel Auth Request"),
				router.WithDescription("Terminates an active auth request, scoped by the capability token in the body. Cancelling a parked confirmation makes it unanswerable. Scope denials are indistinguishable from missing requests."),
				router.WithPathParam("id", "The auth request identifier", ""),
				router.WithRequestBody(dto.AuthRequestCancelRequest{}, "Auth request cancellation", true),
				router.WithSuccessResponse(http.StatusOK, "Auth request cancelled"),
				router.WithErrorResponses(router.DefineSwaggerErrorResponses(
					router.DefineSwaggerErrorResponse(http.StatusBadRequest, "Invalid request"),
					router.DefineSwaggerErrorResponse(http.StatusNotFound, "Auth request not found or scope denied"),
					router.DefineSwaggerErrorResponse(http.StatusConflict, "Auth request is no longer active"),
					router.DefineSwaggerErrorResponse(http.StatusInternalServerError, "Internal server error"),
				)),
			),
			router.WithAccess(""),
		),
		router.NewRoute(http.MethodPost, "/api/auth/requests/:id/confirm", a.authRequestConfirm,
			router.WithSwaggerOptions(
				router.WithSummary("Confirm Auth Request"),
				router.WithDescription("Answers a parked confirmation for an auth request whose verified identity is unbound and no browser session was present. Optional auth applies: an authenticated browser contributes its session as the dispatch actor, while anonymous callers may only choose create_new_account (the dispatcher rejects link_existing without a session). The capability token must match the one issued at creation."),
				router.WithPathParam("id", "The auth request identifier", ""),
				router.WithRequestBody(dto.AuthRequestConfirmRequest{}, "Confirmation choice", true),
				router.WithSuccessResponse(http.StatusOK, "Confirmation resolved",
					router.WithJSONContent(dto.AuthRequestAccountOutcome{}),
				),
				router.WithErrorResponses(router.DefineSwaggerErrorResponses(
					router.DefineSwaggerErrorResponse(http.StatusBadRequest, "Invalid request or unknown confirmation choice"),
					router.DefineSwaggerErrorResponse(http.StatusForbidden, "Invalid confirmation choice"),
					router.DefineSwaggerErrorResponse(http.StatusNotFound, "Auth request or confirmation not found"),
					router.DefineSwaggerErrorResponse(http.StatusConflict, "Auth request is no longer active"),
					router.DefineSwaggerErrorResponse(http.StatusInternalServerError, "Internal server error"),
				)),
			),
			router.WithAccess(""),
			router.WithMiddlewares(optionalAuthMw),
		),
	}
}

// authRequestProof ingests a signed proof for a pending auth request. The
// flow is resolved agnostically from the core registry by key type; the ingest
// contract is asserted structurally because core.AuthFlow does not declare
// IngestProof. Verification is delegated entirely to the flow plugin (challenge
// binding, key/policy rules, completion source): any error leaves nothing
// recorded, so an incomplete proof can never complete a request. The browser
// receives only the registered generic account-error message; failure details
// are logged for operators. The request id in the path is the unguessable id
// returned at creation, which scopes submission to the creating client. The
// caller key is passed through after whitespace trimming only — mapping a key
// to an identity reference is the resolved flow's responsibility — and
// metadata is forwarded opaquely within transport bounds; the dashboard holds
// no key-format or flow-shape knowledge.
func (a *API) authRequestProof(c echo.Context) error {
	ctx := httputil.Context(c)

	var requestDto dto.AuthRequestProofRequest
	if _, ok := httputil.DecodeAndValidateRequest[*dto.AuthRequestProofRequest, *dto.AuthRequestProofRequest](ctx, &requestDto); !ok {
		return nil
	}

	requestID := strings.TrimSpace(c.Param("id"))
	if requestID == "" {
		return ctx.Error(core.NewAccountError(core.ErrKeyInvalidLogin, fmt.Errorf("missing auth request id")), http.StatusBadRequest)
	}

	key := strings.TrimSpace(requestDto.Key)
	if key == "" {
		return ctx.Error(core.NewAccountError(core.ErrKeyInvalidLogin, fmt.Errorf("missing key")), http.StatusBadRequest)
	}

	flow, ok := core.GetAuthFlow(requestDto.KeyType)
	if !ok {
		return ctx.Error(core.NewAccountError(core.ErrKeyInvalidLogin, fmt.Errorf("unsupported key type: %s", requestDto.KeyType)), http.StatusBadRequest)
	}

	ingester, ok := flow.(authFlowProofIngester)
	if !ok {
		a.Logger().Error("resolved auth flow does not accept proof ingestion",
			zap.String("key_type", requestDto.KeyType),
		)
		return ctx.Error(core.NewAccountError(core.ErrKeyInvalidLogin, fmt.Errorf("key type does not support proof submission")), http.StatusBadRequest)
	}

	metadata, err := normalizeProofMetadata(json.RawMessage(requestDto.Metadata))
	if err != nil {
		a.Logger().Warn("rejecting auth request proof metadata", zap.Error(err))
		return ctx.Error(core.NewAccountError(core.ErrKeyInvalidLogin, err), http.StatusBadRequest)
	}

	// Defense in depth: the DTO schema bounds normally refuse these at decode
	// time; this keeps the route safe if those bounds are ever loosened.
	if len(requestDto.Message) > dto.MaxAuthProofMessageLen || len(requestDto.Signature) > dto.MaxAuthProofSignatureLen {
		a.Logger().Warn("rejecting oversized auth request proof fields",
			zap.String("key_type", requestDto.KeyType),
			zap.Int("message_bytes", len(requestDto.Message)),
			zap.Int("signature_bytes", len(requestDto.Signature)),
		)
		return ctx.Error(core.NewAccountError(core.ErrKeyInvalidLogin, fmt.Errorf("proof fields exceed permitted size")), http.StatusBadRequest)
	}

	proof, err := json.Marshal(struct {
		Message   string `json:"message"`
		Signature string `json:"signature"`
	}{
		Message:   requestDto.Message,
		Signature: requestDto.Signature,
	})
	if err != nil {
		return ctx.Error(core.NewAccountError(core.ErrKeyInvalidLogin, err), http.StatusInternalServerError)
	}

	coreCtx := a.Context().WithRequestContext(c.Request().Context())
	if err := ingester.IngestProof(coreCtx, requestID, key, metadata, proof); err != nil {
		a.Logger().Error("auth request proof ingestion failed",
			zap.Error(err),
			zap.String("key_type", requestDto.KeyType),
			zap.String("request_id", requestID),
		)
		return ctx.Error(core.NewAccountError(core.ErrKeyInvalidLogin, err), http.StatusBadRequest)
	}

	responseModel := &dto.AuthRequestProofResponse{Status: "accepted"}
	var responseDto dto.AuthRequestProofResponse
	return httputil.EncodeResponse(ctx, responseModel, &responseDto)
}

// ---- auth request lifecycle handlers ----

// authRequestServiceOrError fails closed while the auth request service is
// unavailable (misconfiguration or a test harness without it): routes never
// serve lifecycle operations they cannot back.
func (a *API) authRequestServiceOrError(ctx httputil.RequestContext) (authrequest.AuthRequestService, bool) {
	if a.authRequest == nil {
		a.Logger().Error("auth request service unavailable")
		_ = ctx.Error(errors.New("auth request failed"), http.StatusInternalServerError)
		return nil, false
	}
	return a.authRequest, true
}

// authRequestCreate starts an auth request of the given flow type and returns
// the capability token that scopes polling, cancellation, and confirmation to
// this caller. The token is delivered once here and is not recoverable
// server-side beyond scoping checks. Flow options are validated by the
// resolved flow; unknown flow types fail closed as unregistered.
func (a *API) authRequestCreate(c echo.Context) error {
	ctx := httputil.Context(c)
	svc, ok := a.authRequestServiceOrError(ctx)
	if !ok {
		return nil
	}

	var requestDto dto.AuthRequestCreateRequest
	if _, ok := httputil.DecodeAndValidateRequest[*dto.AuthRequestCreateRequest, *dto.AuthRequestCreateRequest](ctx, &requestDto); !ok {
		return nil // Error handled by DecodeAndValidateRequest
	}

	flowType := strings.TrimSpace(requestDto.Type)
	if flowType == "" {
		return ctx.Error(errors.New("invalid auth request"), http.StatusBadRequest)
	}

	coreCtx := a.Context().WithRequestContext(c.Request().Context())
	req, token, err := svc.Create(coreCtx, flowType, requestDto.Options)
	if err != nil {
		return a.mapAuthRequestError(ctx, err)
	}

	// 201 with the one-time capability token: httputil.EncodeResponse encodes
	// 200 only, so the create response goes through echo's JSON directly.
	responseDto := dto.AuthRequestCreateResponse{
		ID:              req.ID,
		CapabilityToken: token,
		Type:            req.Type,
		Status:          string(req.Status),
		Presentation:    dto.NewJSONRawMessageSchema(req.Presentation),
		ExpiresAt:       req.ExpiresAt,
	}
	return ctx.JSON(http.StatusCreated, &responseDto)
}

// authRequestPoll reads a request for the creating caller and reports the
// account-dispatch outcome once completed. Scoped by the capability token in
// the ?token query parameter; scope denials are indistinguishable from missing
// requests. When dispatch issued a session, the response carries it in the
// account block and sets the auth cookie (delivery failure never fabricates or
// hides a session: the JSON body still carries the token).
func (a *API) authRequestPoll(c echo.Context) error {
	ctx := httputil.Context(c)
	svc, ok := a.authRequestServiceOrError(ctx)
	if !ok {
		return nil
	}

	id := strings.TrimSpace(c.Param("id"))
	if id == "" {
		return ctx.Error(errors.New("invalid auth request"), http.StatusBadRequest)
	}
	token := strings.TrimSpace(c.QueryParam("token"))
	if token == "" {
		return ctx.Error(errors.New("invalid auth request"), http.StatusBadRequest)
	}

	coreCtx := a.Context().WithRequestContext(c.Request().Context())
	req, outcome, err := svc.Poll(coreCtx, id, token)
	if err != nil {
		return a.mapAuthRequestError(ctx, err)
	}

	responseModel := &dto.AuthRequestPollResponse{
		ID:        req.ID,
		Type:      req.Type,
		Status:    string(req.Status),
		CreatedAt: req.CreatedAt,
		ExpiresAt: req.ExpiresAt,
		Outcome:   req.Outcome,
	}
	if req.Status == core.AuthRequestStatusCompleted {
		account := dto.AuthRequestAccountOutcome{Status: string(outcome.Status)}
		if outcome.Status == authrequest.DispatchStatusSessionIssued || outcome.Status == authrequest.DispatchStatusLinked {
			account.UserID = outcome.UserID
		}
		if outcome.Status == authrequest.DispatchStatusSessionIssued && outcome.Token != "" {
			account.Token = outcome.Token
			a.deliverSessionCookie(c, outcome.Token)
		}
		responseModel.Account = &account
	}

	var responseDto dto.AuthRequestPollResponse
	return httputil.EncodeResponse(ctx, responseModel, &responseDto)
}

// authRequestCancel terminates an active request, scoped by the capability
// token in the body. Cancelling a parked confirmation makes it unanswerable:
// the pending choice is rejected as finalized at confirm time.
func (a *API) authRequestCancel(c echo.Context) error {
	ctx := httputil.Context(c)
	svc, ok := a.authRequestServiceOrError(ctx)
	if !ok {
		return nil
	}

	var requestDto dto.AuthRequestCancelRequest
	if _, ok := httputil.DecodeAndValidateRequest[*dto.AuthRequestCancelRequest, *dto.AuthRequestCancelRequest](ctx, &requestDto); !ok {
		return nil // Error handled by DecodeAndValidateRequest
	}

	id := strings.TrimSpace(c.Param("id"))
	if id == "" || strings.TrimSpace(requestDto.CapabilityToken) == "" {
		return ctx.Error(errors.New("invalid auth request"), http.StatusBadRequest)
	}

	coreCtx := a.Context().WithRequestContext(c.Request().Context())
	if err := svc.Cancel(coreCtx, id, requestDto.CapabilityToken); err != nil {
		return a.mapAuthRequestError(ctx, err)
	}
	return ctx.NoContent(http.StatusOK)
}

// authRequestConfirm answers a parked confirmation on behalf of the creating
// caller. Optional auth applies: an authenticated browser contributes its
// session as the dispatch actor, while anonymous callers may only choose
// create_new_account (the dispatcher rejects link_existing without a session).
// The capability token must match the one issued at creation; scope denials,
// finalized requests, and invalid choices all fail closed before any account
// state is touched.
func (a *API) authRequestConfirm(c echo.Context) error {
	ctx := httputil.Context(c)
	svc, ok := a.authRequestServiceOrError(ctx)
	if !ok {
		return nil
	}

	var requestDto dto.AuthRequestConfirmRequest
	if _, ok := httputil.DecodeAndValidateRequest[*dto.AuthRequestConfirmRequest, *dto.AuthRequestConfirmRequest](ctx, &requestDto); !ok {
		return nil // Error handled by DecodeAndValidateRequest
	}

	id := strings.TrimSpace(c.Param("id"))
	if id == "" || strings.TrimSpace(requestDto.CapabilityToken) == "" {
		return ctx.Error(errors.New("invalid auth request"), http.StatusBadRequest)
	}

	choice := authrequest.ConfirmationChoice{}
	switch strings.TrimSpace(requestDto.Choice) {
	case authChoiceCreateNewAccount:
		choice.CreateNewAccount = true
	case authChoiceLinkExisting:
		choice.CreateNewAccount = false
	default:
		a.Logger().Warn("unknown auth request confirmation choice",
			zap.String("request_id", id), zap.String("choice", requestDto.Choice))
		return ctx.Error(errors.New("invalid auth request"), http.StatusBadRequest)
	}

	// Optional auth: UserID is zero for anonymous callers; the dispatcher
	// enforces that link choices require an authenticated session.
	userID, _ := mcontext.GetUserID(c)
	actor := authrequest.DispatchActor{UserID: userID, IP: c.RealIP()}

	coreCtx := a.Context().WithRequestContext(c.Request().Context())
	result, err := svc.Confirm(coreCtx, id, requestDto.CapabilityToken, choice, actor)
	if err != nil {
		return a.mapAuthRequestError(ctx, err)
	}

	accountModel := &dto.AuthRequestAccountOutcome{Status: string(result.Status)}
	if result.Status == authrequest.DispatchStatusSessionIssued || result.Status == authrequest.DispatchStatusLinked {
		accountModel.UserID = result.UserID
	}
	if result.Status == authrequest.DispatchStatusSessionIssued && result.Token != "" {
		accountModel.Token = result.Token
		a.deliverSessionCookie(c, result.Token)
	}

	var accountDto dto.AuthRequestAccountOutcome
	return httputil.EncodeResponse(ctx, accountModel, &accountDto)
}

// deliverSessionCookie hands an issued session token to the browser as the
// auth cookie, mirroring how login routes hand sessions over. Delivery is
// additive: the JSON body still carries the token for non-browser clients,
// and a failure here never fabricates or hides a session — it only logs.
func (a *API) deliverSessionCookie(c echo.Context, token string) {
	if err := a.setAuthCookie(c, token); err != nil {
		a.Logger().Error("auth request session cookie delivery failed", zap.Error(err))
	}
}

// mapAuthRequestError translates service and dispatch failures to generic
// browser-facing errors. Scope denials are indistinguishable from missing
// requests so an unscoped caller cannot learn whether a request ID exists;
// detail always goes to operator logs, never to the response.
func (a *API) mapAuthRequestError(ctx httputil.RequestContext, err error) error {
	switch {
	case errors.Is(err, core.ErrAuthRequestScopeDenied), errors.Is(err, core.ErrAuthRequestNotFound):
		return a.writeAuthRequestGeneric(ctx, http.StatusNotFound, "auth request not found", err)
	case errors.Is(err, core.ErrAuthRequestFinalized):
		return a.writeAuthRequestGeneric(ctx, http.StatusConflict, "auth request is no longer active", err)
	case errors.Is(err, authrequest.ErrConfirmationNotFound):
		return a.writeAuthRequestGeneric(ctx, http.StatusNotFound, "confirmation not available", err)
	case errors.Is(err, authrequest.ErrChoiceInvalid):
		return a.writeAuthRequestGeneric(ctx, http.StatusForbidden, "invalid confirmation choice", err)
	case errors.Is(err, core.ErrAuthFlowNotRegistered):
		return a.writeAuthRequestGeneric(ctx, http.StatusBadRequest, "unknown auth flow", err)
	default:
		return a.writeAuthRequestGeneric(ctx, http.StatusInternalServerError, "auth request failed", err)
	}
}

// writeAuthRequestGeneric logs the real error for operators and returns a
// generic error to the browser.
func (a *API) writeAuthRequestGeneric(ctx httputil.RequestContext, status int, msg string, cause error) error {
	a.Logger().Error("auth requests API: "+msg,
		zap.Error(cause),
		zap.String("path", ctx.Path()),
		zap.Int("status", status))
	return ctx.Error(errors.New(msg), status)
}
