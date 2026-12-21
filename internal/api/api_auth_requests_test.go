package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.lumeweb.com/portal-plugin-dashboard/internal"
	"go.lumeweb.com/portal-plugin-dashboard/internal/api/dto"
	"go.lumeweb.com/portal/core"
	coreTesting "go.lumeweb.com/portal/core/testing"
)

// fakeAuthFlow implements core.AuthFlow plus the structural IngestProof
// contract, so route tests exercise proof ingestion without importing any
// plugin implementation. ResetState clears the flow registry between tests.
type fakeAuthFlow struct {
	ingestCalls []fakeIngestCall
	ingestErr   error
}

type fakeIngestCall struct {
	requestID string
	key       string
	metadata  json.RawMessage
	proof     []byte
}

func (f *fakeAuthFlow) Type() string { return "dash" }

func (f *fakeAuthFlow) Create(core.Context, map[string]any) (json.RawMessage, time.Time, error) {
	return json.RawMessage(`{"nonce":"n","message":"m"}`), time.Now().Add(time.Minute), nil
}

func (f *fakeAuthFlow) Poll(core.Context, string) (string, error) { return "", nil }

func (f *fakeAuthFlow) TerminalOutcomes() []string { return []string{"verified"} }

func (f *fakeAuthFlow) IngestProof(_ core.Context, requestID string, key string, metadata json.RawMessage, proof []byte) error {
	f.ingestCalls = append(f.ingestCalls, fakeIngestCall{requestID: requestID, key: key, metadata: metadata, proof: proof})
	return f.ingestErr
}

// plainAuthFlow implements only core.AuthFlow — no IngestProof — proving the
// route fails closed for flows that cannot accept proofs.
type plainAuthFlow struct{}

func (plainAuthFlow) Type() string { return "dash" }

func (plainAuthFlow) Create(core.Context, map[string]any) (json.RawMessage, time.Time, error) {
	return nil, time.Time{}, errors.New("not used in tests")
}

func (plainAuthFlow) Poll(core.Context, string) (string, error) { return "", nil }

func (plainAuthFlow) TerminalOutcomes() []string { return nil }

var (
	_ core.AuthFlow         = (*fakeAuthFlow)(nil)
	_ authFlowProofIngester = (*fakeAuthFlow)(nil)
	_ core.AuthFlow         = plainAuthFlow{}
)

func postAuthRequestProof(tb coreTesting.TB, ctx coreTesting.TestContext, path string, body dto.AuthRequestProofRequest) *httptest.ResponseRecorder {
	httpSvc := core.GetService[core.HTTPService](ctx, core.HTTP_SERVICE)
	r := ctx.Router()
	domain := httpSvc.APISubdomain(internal.PLUGIN_NAME, false)

	b, err := json.Marshal(body)
	require.NoError(tb, err)

	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
	req.Host = domain
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestAuthRequestProof_AcceptsAndRecords(t *testing.T) {
	coreTesting.RunTestCase(t, func(tb coreTesting.TB, ctx coreTesting.TestContext) {
		flow := &fakeAuthFlow{}
		core.RegisterAuthFlow("dash", flow)

		w := postAuthRequestProof(tb, ctx, "/api/auth/requests/req-abc123/proof", dto.AuthRequestProofRequest{
			KeyType:   "dash",
			Key:       "7r4testidentityid",
			Message:   "sign this challenge",
			Signature: "sig-bytes",
		})

		require.Equal(tb, http.StatusOK, w.Code, "body: %s", w.Body.String())

		var resp dto.AuthRequestProofResponse
		require.NoError(tb, json.Unmarshal(w.Body.Bytes(), &resp))
		assert.Equal(tb, "accepted", resp.Status)

		require.Len(tb, flow.ingestCalls, 1, "exactly one ingest call")
		call := flow.ingestCalls[0]
		assert.Equal(tb, "req-abc123", call.requestID)
		assert.Equal(tb, "7r4testidentityid", call.key)
		assert.JSONEq(tb, "{}", string(call.metadata), "omitted metadata defaults to {}")

		var proof struct {
			Message   string `json:"message"`
			Signature string `json:"signature"`
		}
		require.NoError(tb, json.Unmarshal(call.proof, &proof))
		assert.Equal(tb, "sign this challenge", proof.Message)
		assert.Equal(tb, "sig-bytes", proof.Signature)
	})
}

func TestAuthRequestProof_UnsupportedKeyType(t *testing.T) {
	coreTesting.RunTestCase(t, func(tb coreTesting.TB, ctx coreTesting.TestContext) {
		w := postAuthRequestProof(tb, ctx, "/api/auth/requests/req-x/proof", dto.AuthRequestProofRequest{
			KeyType:   "ethereum",
			Key:       "0xabc",
			Message:   "m",
			Signature: "s",
		})

		assert.Equal(tb, http.StatusBadRequest, w.Code, "body: %s", w.Body.String())
	})
}

func TestAuthRequestProof_FlowWithoutIngestSupportFailsClosed(t *testing.T) {
	coreTesting.RunTestCase(t, func(tb coreTesting.TB, ctx coreTesting.TestContext) {
		core.RegisterAuthFlow("dash", plainAuthFlow{})

		w := postAuthRequestProof(tb, ctx, "/api/auth/requests/req-x/proof", dto.AuthRequestProofRequest{
			KeyType:   "dash",
			Key:       "7r4testidentityid",
			Message:   "m",
			Signature: "s",
		})

		assert.Equal(tb, http.StatusBadRequest, w.Code, "body: %s", w.Body.String())
		assert.NotContains(tb, w.Body.String(), "accepted", "a flow that cannot accept proofs must not report acceptance")
	})
}

func TestAuthRequestProof_IngestFailureStaysGenericAndClosed(t *testing.T) {
	coreTesting.RunTestCase(t, func(tb coreTesting.TB, ctx coreTesting.TestContext) {
		flow := &fakeAuthFlow{ingestErr: errors.New("oracle unreachable sentinel-oracle-detail")}
		core.RegisterAuthFlow("dash", flow)

		w := postAuthRequestProof(tb, ctx, "/api/auth/requests/req-x/proof", dto.AuthRequestProofRequest{
			KeyType:   "dash",
			Key:       "7r4testidentityid",
			Message:   "m",
			Signature: "s",
		})

		assert.Equal(tb, http.StatusBadRequest, w.Code, "body: %s", w.Body.String())
		assert.False(tb, strings.Contains(w.Body.String(), "sentinel-oracle-detail"),
			"verification details must not leak to the browser; they belong in operator logs only")
		require.Len(tb, flow.ingestCalls, 1, "the attempt reached the flow; completion remains gated by the flow's own verified-proof record")
	})
}

func TestAuthRequestProof_NullMetadataContentDefaultsToEmptyObject(t *testing.T) {
	coreTesting.RunTestCase(t, func(tb coreTesting.TB, ctx coreTesting.TestContext) {
		flow := &fakeAuthFlow{}
		core.RegisterAuthFlow("dash", flow)

		w := postAuthRequestProof(tb, ctx, "/api/auth/requests/req-null/proof", dto.AuthRequestProofRequest{
			KeyType:   "dash",
			Key:       "7r4testidentityid",
			Metadata:  dto.NewJSONRawMessageSchema([]byte("null")),
			Message:   "m",
			Signature: "s",
		})

		require.Equal(tb, http.StatusOK, w.Code, "body: %s", w.Body.String())
		require.Len(tb, flow.ingestCalls, 1)
		assert.JSONEq(tb, "{}", string(flow.ingestCalls[0].metadata),
			"metadata whose content is JSON null must not be forwarded as-is; it defaults to an empty object")
	})
}

func TestAuthRequestProof_OversizedMetadataRejectedFailClosed(t *testing.T) {
	coreTesting.RunTestCase(t, func(tb coreTesting.TB, ctx coreTesting.TestContext) {
		flow := &fakeAuthFlow{}
		core.RegisterAuthFlow("dash", flow)

		oversized := dto.NewJSONRawMessageSchema([]byte(`"` + strings.Repeat("a", maxAuthRequestMetadataBytes+1) + `"`))
		w := postAuthRequestProof(tb, ctx, "/api/auth/requests/req-big/proof", dto.AuthRequestProofRequest{
			KeyType:   "dash",
			Key:       "7r4testidentityid",
			Metadata:  oversized,
			Message:   "m",
			Signature: "s",
		})

		assert.Equal(tb, http.StatusBadRequest, w.Code, "body: %s", w.Body.String())
		require.Len(tb, flow.ingestCalls, 0, "oversized metadata must never reach the flow")
		assert.NotContains(tb, w.Body.String(), "exceeds",
			"internal rejection wording must not leak to the browser")
	})
}

func TestAuthRequestProof_OversizedProofFieldsRejectedFailClosed(t *testing.T) {
	coreTesting.RunTestCase(t, func(tb coreTesting.TB, ctx coreTesting.TestContext) {
		flow := &fakeAuthFlow{}
		core.RegisterAuthFlow("dash", flow)

		big := strings.Repeat("a", dto.MaxAuthProofMessageLen+1)

		w := postAuthRequestProof(tb, ctx, "/api/auth/requests/req-msg/proof", dto.AuthRequestProofRequest{
			KeyType:   "dash",
			Key:       "7r4testidentityid",
			Message:   big,
			Signature: "s",
		})
		assert.Equal(tb, http.StatusUnprocessableEntity, w.Code, "oversized fields are refused at decode-time validation; body: %s", w.Body.String())

		w = postAuthRequestProof(tb, ctx, "/api/auth/requests/req-sig/proof", dto.AuthRequestProofRequest{
			KeyType:   "dash",
			Key:       "7r4testidentityid",
			Message:   "m",
			Signature: big,
		})
		assert.Equal(tb, http.StatusUnprocessableEntity, w.Code, "oversized fields are refused at decode-time validation; body: %s", w.Body.String())

		require.Len(tb, flow.ingestCalls, 0, "oversized proof fields must never reach the flow")
	})
}

func TestAuthRequestProof_BlankKeyRejected(t *testing.T) {
	coreTesting.RunTestCase(t, func(tb coreTesting.TB, ctx coreTesting.TestContext) {
		flow := &fakeAuthFlow{}
		core.RegisterAuthFlow("dash", flow)

		w := postAuthRequestProof(tb, ctx, "/api/auth/requests/req-blank/proof", dto.AuthRequestProofRequest{
			KeyType:   "dash",
			Key:       "   ",
			Message:   "m",
			Signature: "s",
		})

		assert.Equal(tb, http.StatusBadRequest, w.Code, "body: %s", w.Body.String())
		require.Len(tb, flow.ingestCalls, 0, "a blank key must never reach the flow")
	})
}

func TestNormalizeProofMetadata(t *testing.T) {
	got, err := normalizeProofMetadata(nil)
	require.NoError(t, err)
	assert.JSONEq(t, "{}", string(got))

	got, err = normalizeProofMetadata(json.RawMessage(`null`))
	require.NoError(t, err)
	assert.JSONEq(t, "{}", string(got))

	got, err = normalizeProofMetadata(json.RawMessage("  null  "))
	require.NoError(t, err)
	assert.JSONEq(t, "{}", string(got))

	got, err = normalizeProofMetadata(json.RawMessage(`{"dpns_name":"example"}`))
	require.NoError(t, err)
	assert.Equal(t, `{"dpns_name":"example"}`, string(got), "valid metadata passes through opaquely")

	_, err = normalizeProofMetadata(json.RawMessage(`not json`))
	assert.Error(t, err, "invalid JSON is rejected at the transport boundary")

	_, err = normalizeProofMetadata(json.RawMessage(`"` + strings.Repeat("a", maxAuthRequestMetadataBytes+1) + `"`))
	assert.Error(t, err, "oversized metadata is rejected at the transport boundary")
}

// postAuthRequestRawBody posts a hand-written JSON body, for wire-level cases
// the DTO marshal cannot express.
func postAuthRequestRawBody(tb coreTesting.TB, ctx coreTesting.TestContext, path string, body string) *httptest.ResponseRecorder {
	httpSvc := core.GetService[core.HTTPService](ctx, core.HTTP_SERVICE)
	r := ctx.Router()
	domain := httpSvc.APISubdomain(internal.PLUGIN_NAME, false)

	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Host = domain
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestAuthRequestProof_JSONObjectMetadataWireForm(t *testing.T) {
	coreTesting.RunTestCase(t, func(tb coreTesting.TB, ctx coreTesting.TestContext) {
		flow := &fakeAuthFlow{}
		core.RegisterAuthFlow("dash", flow)

		body := `{"key_type":"dash","key":"7r4testidentityid","metadata":{"dpns_name":"example"},"message":"m","signature":"s"}`
		w := postAuthRequestRawBody(tb, ctx, "/api/auth/requests/req-wire/proof", body)

		require.Equal(tb, http.StatusOK, w.Code, "body: %s", w.Body.String())
		require.Len(tb, flow.ingestCalls, 1)
		assert.JSONEq(tb, `{"dpns_name":"example"}`, string(flow.ingestCalls[0].metadata),
			"a JSON object metadata must be accepted as the swagger schema declares")
	})
}
