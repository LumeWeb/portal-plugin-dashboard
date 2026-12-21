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

func (r *AuthRequestProofRequest) Schema() *z.StructSchema {
	return z.Struct(z.Shape{
		"KeyType":   z.String().Required(),
		"Key":       z.String().Required(),
		"Message":   z.String().Required(),
		"Signature": z.String().Required(),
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
