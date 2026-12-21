package api

import (
	"bytes"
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
