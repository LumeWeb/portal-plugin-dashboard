package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/labstack/echo/v4"
	"go.lumeweb.com/httputil"
	"go.lumeweb.com/portal-plugin-dashboard/internal/api/dto"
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

func (a *API) buildAuthRequestRoutes() []router.Route {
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
// returned at creation, which scopes submission to the creating client.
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

	metadata := json.RawMessage(requestDto.Metadata)
	if len(metadata) == 0 {
		metadata = json.RawMessage(`{}`)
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
	if err := ingester.IngestProof(coreCtx, requestID, requestDto.Key, metadata, proof); err != nil {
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
