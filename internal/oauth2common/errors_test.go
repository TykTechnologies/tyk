package oauth2common

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestUnexpectedTokenTypeError_Error(t *testing.T) {
	const accessToken = "urn:ietf:params:oauth:token-type:access_token"
	const jwtType = "urn:ietf:params:oauth:token-type:jwt"

	tests := []struct {
		name string
		err  *UnexpectedTokenTypeError
		want string
	}{
		{
			name: "mismatched issued_token_type",
			err:  &UnexpectedTokenTypeError{Requested: accessToken, Issued: jwtType, TokenType: "Bearer"},
			want: `exchange response issued_token_type "` + jwtType + `" does not match requested_token_type "` + accessToken + `"`,
		},
		{
			name: "token_type N_A with no issued_token_type",
			err:  &UnexpectedTokenTypeError{Requested: accessToken, TokenType: "N_A"},
			want: `exchange response token_type "N_A" is not usable as requested_token_type "` + accessToken + `"`,
		},
		{
			name: "token_type N_A with a matching issued_token_type",
			err:  &UnexpectedTokenTypeError{Requested: accessToken, Issued: accessToken, TokenType: "N_A"},
			want: `exchange response token_type "N_A" is not usable as requested_token_type "` + accessToken + `"`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.err.Error())
		})
	}
}
