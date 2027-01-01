package model

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestClient_GenerateSecret(t *testing.T) {
	c := &Client{}

	pw, err := c.GenerateSecret()
	require.NoError(t, err)

	assert.NoError(t, c.ValidateSecret(pw))
	assert.Error(t, c.ValidateSecret("bad-pw"))
	assert.Error(t, c.ValidateSecret(fmt.Sprintf("%sa", pw)))
}

func TestClient_ValidateSecret(t *testing.T) {
	c := &Client{}
	assert.Error(t, c.ValidateSecret("a"))

	c = &Client{SecretHash: "zzzz"}
	assert.Error(t, c.ValidateSecret("a"))
}

func TestClient_UserAllowed(t *testing.T) {
	t.Run("all users allowed", func(t *testing.T) {
		c := &Client{AllowAllUsers: true}

		assert.True(t, c.UserAllowed([]string{"a", "b", "c"}))
		assert.True(t, c.UserAllowed([]string{}))
	})

	t.Run("validate role membership", func(t *testing.T) {
		c := &Client{AllowedRoles: []string{"yes"}}

		assert.True(t, c.UserAllowed([]string{"aa", "bb", "yes", "dd"}))
		assert.True(t, c.UserAllowed([]string{"yes"}))
		assert.False(t, c.UserAllowed([]string{}))
		assert.False(t, c.UserAllowed([]string{"aa", "bb"}))
	})
}
