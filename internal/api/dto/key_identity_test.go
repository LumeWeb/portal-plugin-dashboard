package dto

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestJSONRawMessageSchema_WireContract pins the metadata wire format to the
// declared object schema: raw JSON in, raw JSON out — never a base64 string.
func TestJSONRawMessageSchema_WireContract(t *testing.T) {
	type envelope struct {
		Metadata JSONRawMessageSchema `json:"metadata,omitempty"`
	}

	t.Run("marshals raw JSON content", func(t *testing.T) {
		b, err := json.Marshal(envelope{Metadata: NewJSONRawMessageSchema([]byte(`{"dpns_name":"example"}`))})
		require.NoError(t, err)
		assert.Equal(t, `{"metadata":{"dpns_name":"example"}}`, string(b),
			"wire form must be raw JSON matching the declared object schema")
	})

	t.Run("unmarshals a JSON object directly", func(t *testing.T) {
		var e envelope
		require.NoError(t, json.Unmarshal([]byte(`{"metadata":{"chain_id":1}}`), &e))
		assert.Equal(t, `{"chain_id":1}`, string(e.Metadata),
			"object metadata must be stored verbatim instead of rejected as base64")
	})

	t.Run("round-trips unchanged", func(t *testing.T) {
		original := envelope{Metadata: NewJSONRawMessageSchema([]byte(`{"a":[1,2],"b":"x"}`))}
		b, err := json.Marshal(original)
		require.NoError(t, err)

		var got envelope
		require.NoError(t, json.Unmarshal(b, &got))
		assert.Equal(t, string(original.Metadata), string(got.Metadata), "round-trip must preserve content")
	})

	t.Run("omitted when empty", func(t *testing.T) {
		b, err := json.Marshal(envelope{})
		require.NoError(t, err)
		assert.Equal(t, `{}`, string(b), "empty metadata must stay omitted")
	})

	t.Run("invalid stored bytes degrade to an empty object", func(t *testing.T) {
		b, err := json.Marshal(NewJSONRawMessageSchema([]byte(`not-json`)))
		require.NoError(t, err)
		assert.Equal(t, `{}`, string(b),
			"invalid stored metadata must degrade instead of failing the response encode")
	})
}
