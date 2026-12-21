package dto

import (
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
