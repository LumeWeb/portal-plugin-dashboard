package dto

import (
	"time"

	z "github.com/Oudwins/zog"
	"go.lumeweb.com/httputil"
)

var (
	_ httputil.DTOValidator                           = (*AuthRequestProofRequest)(nil)
	_ httputil.DTORequest[*AuthRequestProofRequest]   = (*AuthRequestProofRequest)(nil)
	_ httputil.DTOResponse[*AuthRequestProofResponse] = (*AuthRequestProofResponse)(nil)
)

// AuthRequestProofRequest is the request body for submitting a signed proof
// against a pending auth request. The request id comes from the URL path (it
// was returned at creation); key_type selects the auth flow from the core
// registry; message + signature are the wallet signature over the challenge
// message the flow issued at creation.
type AuthRequestProofRequest struct {
	KeyType   string               `json:"key_type"`
	Key       string               `json:"key"`
	Metadata  JSONRawMessageSchema `json:"metadata,omitempty"`
	Message   string               `json:"message"`
	Signature string               `json:"signature"`
}

// MaxAuthProofMessageLen and MaxAuthProofSignatureLen bound the proof fields
// at decode time: this surface is unauthenticated, so absurd payloads must be
// refused before the handler buffers and validates them. The route re-checks
// both limits before building the proof payload. The values are deliberately
// generous — they constrain no legitimate proof shape.
const (
	MaxAuthProofMessageLen   = 8 * 1024
	MaxAuthProofSignatureLen = 8 * 1024
)

// Decode-time bounds on the routing/identity fields: generous enough that no
// legitimate key type or identifier is affected, refusing only absurd payloads
// on this unauthenticated surface.
const (
	maxAuthKeyTypeLen = 256
	maxAuthKeyLen     = 4096
)

func (r *AuthRequestProofRequest) Schema() *z.StructSchema {
	return z.Struct(z.Shape{
		"KeyType":   z.String().Max(maxAuthKeyTypeLen).Required(),
		"Key":       z.String().Max(maxAuthKeyLen).Required(),
		"Message":   z.String().Max(MaxAuthProofMessageLen).Required(),
		"Signature": z.String().Max(MaxAuthProofSignatureLen).Required(),
	})
}

func (r *AuthRequestProofRequest) ToModel() (*AuthRequestProofRequest, error) {
	return r, nil
}

// AuthRequestProofResponse is the response body for an accepted proof
// submission. Acceptance means the proof was verified and recorded for the
// request; the client then polls the built-in auth-request endpoint, which
// completes only once the flow's poll loop observes the verified result.
type AuthRequestProofResponse struct {
	Status string `json:"status"`
}

func (r *AuthRequestProofResponse) FromModel(model *AuthRequestProofResponse) error {
	r.Status = model.Status
	return nil
}

// ---- auth request lifecycle surface shapes ----

// Decode-time bounds on the lifecycle surface's selectors: generous enough
// that no legitimate flow type, token, or choice is affected, refusing only
// absurd payloads on these public routes.
const (
	maxAuthFlowTypeLen = 256
	maxAuthTokenLen    = 4096
	maxAuthChoiceLen   = 32
)

var (
	_ httputil.DTOValidator                            = (*AuthRequestCreateRequest)(nil)
	_ httputil.DTORequest[*AuthRequestCreateRequest]   = (*AuthRequestCreateRequest)(nil)
	_ httputil.DTOResponse[*AuthRequestCreateResponse] = (*AuthRequestCreateResponse)(nil)
	_ httputil.DTOValidator                            = (*AuthRequestCancelRequest)(nil)
	_ httputil.DTORequest[*AuthRequestCancelRequest]   = (*AuthRequestCancelRequest)(nil)
	_ httputil.DTOValidator                            = (*AuthRequestConfirmRequest)(nil)
	_ httputil.DTORequest[*AuthRequestConfirmRequest]  = (*AuthRequestConfirmRequest)(nil)
	_ httputil.DTOResponse[*AuthRequestPollResponse]   = (*AuthRequestPollResponse)(nil)
	_ httputil.DTOResponse[*AuthRequestAccountOutcome] = (*AuthRequestAccountOutcome)(nil)
)

// AuthRequestCreateRequest is the request body for starting an auth request.
// Type selects the auth flow from the core registry; Options are flow-specific
// and validated by the resolved flow — the dashboard holds no knowledge of
// their shape. The response carries the capability token that scopes polling,
// cancellation, and confirmation to the creating caller; it must be kept by
// the client and is not recoverable server-side.
type AuthRequestCreateRequest struct {
	Type    string         `json:"type"`
	Options map[string]any `json:"options,omitempty"`
}

func (r *AuthRequestCreateRequest) Schema() *z.StructSchema {
	return z.Struct(z.Shape{
		"Type": z.String().Max(maxAuthFlowTypeLen).Required(),
	})
}

func (r *AuthRequestCreateRequest) ToModel() (*AuthRequestCreateRequest, error) {
	return r, nil
}

// AuthRequestCreateResponse is the response body for a created auth request.
// CapabilityToken scopes every subsequent lifecycle operation for this
// caller; Presentation is the flow's opaque display payload (e.g. the QR
// challenge), forwarded verbatim.
type AuthRequestCreateResponse struct {
	ID              string               `json:"id"`
	CapabilityToken string               `json:"capability_token"`
	Type            string               `json:"type"`
	Status          string               `json:"status"`
	Presentation    JSONRawMessageSchema `json:"presentation,omitempty"`
	ExpiresAt       time.Time            `json:"expires_at"`
}

func (r *AuthRequestCreateResponse) FromModel(model *AuthRequestCreateResponse) error {
	r.ID = model.ID
	r.CapabilityToken = model.CapabilityToken
	r.Type = model.Type
	r.Status = model.Status
	r.Presentation = model.Presentation
	r.ExpiresAt = model.ExpiresAt
	return nil
}

// AuthRequestCancelRequest is the request body for cancelling an auth request.
// The capability token proves the caller is the creating browser; scope
// denials are indistinguishable from missing requests on the wire.
type AuthRequestCancelRequest struct {
	CapabilityToken string `json:"capability_token"`
}

func (r *AuthRequestCancelRequest) Schema() *z.StructSchema {
	return z.Struct(z.Shape{
		"CapabilityToken": z.String().Max(maxAuthTokenLen).Required(),
	})
}

func (r *AuthRequestCancelRequest) ToModel() (*AuthRequestCancelRequest, error) {
	return r, nil
}

// AuthRequestConfirmRequest is the request body for answering a parked
// confirmation. Choice is "create_new_account" (provision a new anonymous
// account for the verified identity) or "link_existing" (bind it to the
// caller's authenticated session account; the dispatcher rejects this choice
// for anonymous callers). The capability token must match the one issued at
// creation.
type AuthRequestConfirmRequest struct {
	CapabilityToken string `json:"capability_token"`
	Choice          string `json:"choice"`
}

func (r *AuthRequestConfirmRequest) Schema() *z.StructSchema {
	return z.Struct(z.Shape{
		"CapabilityToken": z.String().Max(maxAuthTokenLen).Required(),
		"Choice":          z.String().Max(maxAuthChoiceLen).Required(),
	})
}

func (r *AuthRequestConfirmRequest) ToModel() (*AuthRequestConfirmRequest, error) {
	return r, nil
}

// AuthRequestPollResponse is the response body for polling an auth request.
// Status tracks the lifecycle FSM; Outcome carries the flow's completion
// descriptor once completed. Account reports the account-dispatch side: its
// Token is present only for verified completions (status session_issued) and
// only in responses to the capability-token holder.
type AuthRequestPollResponse struct {
	ID        string                     `json:"id"`
	Type      string                     `json:"type"`
	Status    string                     `json:"status"`
	CreatedAt time.Time                  `json:"created_at"`
	ExpiresAt time.Time                  `json:"expires_at"`
	Outcome   string                     `json:"outcome,omitempty"`
	Account   *AuthRequestAccountOutcome `json:"account,omitempty"`
}

func (r *AuthRequestPollResponse) FromModel(model *AuthRequestPollResponse) error {
	r.ID = model.ID
	r.Type = model.Type
	r.Status = model.Status
	r.CreatedAt = model.CreatedAt
	r.ExpiresAt = model.ExpiresAt
	r.Outcome = model.Outcome
	if model.Account != nil {
		account := *model.Account
		r.Account = &account
	}
	return nil
}

// AuthRequestAccountOutcome reports the account-dispatch outcome of a
// completed auth request. Status is one of session_issued, linked,
// awaiting_confirmation, or rejected; UserID and Token are set only when a
// session or account resolution happened (Token never before verified
// completion).
type AuthRequestAccountOutcome struct {
	Status string `json:"status"`
	UserID uint   `json:"user_id,omitempty"`
	Token  string `json:"token,omitempty"`
}

func (r *AuthRequestAccountOutcome) FromModel(model *AuthRequestAccountOutcome) error {
	r.Status = model.Status
	r.UserID = model.UserID
	r.Token = model.Token
	return nil
}
