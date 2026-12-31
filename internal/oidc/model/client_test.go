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
