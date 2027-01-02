package handlers

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/lthummus/auththingie2/internal/config"
	"github.com/lthummus/auththingie2/internal/mocks"
	"github.com/lthummus/auththingie2/internal/oidc/model"
)

func TestEnv_HandleOIDCLogin(t *testing.T) {
	t.Run("happy case", func(t *testing.T) {
		_, mockDB, _, _, _, _, mockOIDCProvider, e := makeTestEnv(t)

		mockAuthReq := mocks.NewMockLoginRequest(t)

		now := time.Now()

		mockAuthReq.On("GetClientID").Return("sample-client")
		mockAuthReq.On("RequiresLogin", mock.AnythingOfType("time.Time")).Return(false)
		mockAuthReq.On("GetID").Return("SAMPLEREQUESTID")
		mockOIDCProvider.On("LoginRequestByID", mock.Anything, "SAMPLEREQUESTID").Return(mockAuthReq, nil)
		mockDB.On("GetOIDCClientByID", mock.Anything, "sample-client").Return(&model.Client{
			ID:            "sample-client",
			Enabled:       true,
			AllowAllUsers: true,
		}, nil)
		mockOIDCProvider.On("CompleteAuthRequest", "SAMPLEREQUESTID", sampleNonAdminUser.Id, now, []string(nil)).Return(nil)

		r := buildTestRequest(t, e, sampleNonAdminUser, withLoginTime(now))
		r.URL = &url.URL{
			RawQuery: "request_id=SAMPLEREQUESTID",
		}
		w := httptest.NewRecorder()

		e.HandleOIDCLogin(w, r)

		resp := w.Result()

		assert.Equal(t, http.StatusFound, resp.StatusCode)

		redirectTo, err := resp.Location()
		require.NoError(t, err)

		assert.Equal(t, "/oidc/authorize/callback", redirectTo.Path)
		assert.Equal(t, "id=SAMPLEREQUESTID", redirectTo.RawQuery)
	})

	t.Run("already logged in, but rp wants us to again", func(t *testing.T) {
		_, _, _, _, _, _, mockOIDCProvider, e := makeTestEnv(t)

		mockAuthReq := mocks.NewMockLoginRequest(t)

		now := time.Now()

		mockAuthReq.On("RequiresLogin", now).Return(true)
		mockAuthReq.On("GetID").Return("SAMPLEREQUESTID")
		mockOIDCProvider.On("LoginRequestByID", mock.Anything, "SAMPLEREQUESTID").Return(mockAuthReq, nil)

		r := buildTestRequest(t, e, sampleNonAdminUser, withLoginTime(now))
		r.URL = &url.URL{
			RawQuery: "request_id=SAMPLEREQUESTID",
		}
		w := httptest.NewRecorder()

		e.HandleOIDCLogin(w, r)

		resp := w.Result()

		assert.Equal(t, http.StatusFound, resp.StatusCode)

		redirectTo, err := resp.Location()
		require.NoError(t, err)

		assert.Equal(t, "/login", redirectTo.Path)
		assert.Equal(t, "redirect_uri=%2Foidc%2Flogin%3Frequest_id%3DSAMPLEREQUESTID", redirectTo.RawQuery)
	})

	t.Run("needs login", func(t *testing.T) {
		_, _, _, _, _, v, mockOIDCProvider, e := makeTestEnv(t)

		v.Set(config.ConfigKeyServerAuthURL, "https://auth.example.com")
		mockAuthReq := mocks.NewMockLoginRequest(t)
		mockAuthReq.On("GetID").Return("SAMPLEREQUESTID")

		mockOIDCProvider.On("LoginRequestByID", mock.Anything, "SAMPLEREQUESTID").Return(mockAuthReq, nil)
		r := buildTestRequest(t, e, nil)
		r.URL = &url.URL{
			RawQuery: "request_id=SAMPLEREQUESTID",
		}
		w := httptest.NewRecorder()

		e.HandleOIDCLogin(w, r)

		resp := w.Result()

		assert.Equal(t, http.StatusFound, resp.StatusCode)

		redirectTo, err := resp.Location()
		require.NoError(t, err)
		assert.Equal(t, "/login", redirectTo.Path)
		assert.Equal(t, "https://auth.example.com/oidc/login?request_id=SAMPLEREQUESTID", redirectTo.Query().Get(redirectURLParam))
	})

	t.Run("request id not found", func(t *testing.T) {
		_, _, _, _, _, _, mockOIDCProvider, e := makeTestEnv(t)

		mockOIDCProvider.On("LoginRequestByID", mock.Anything, "MISSINGID").Return(nil, errors.New("missing id"))
		r := buildTestRequest(t, e, nil)
		r.URL = &url.URL{
			RawQuery: "request_id=MISSINGID",
		}
		w := httptest.NewRecorder()

		e.HandleOIDCLogin(w, r)

		assert.Equal(t, http.StatusNotFound, w.Code)

	})

	t.Run("client retrieval error", func(t *testing.T) {
		_, mockDB, _, _, _, _, mockOIDCProvider, e := makeTestEnv(t)

		mockAuthReq := mocks.NewMockLoginRequest(t)

		now := time.Now()

		mockAuthReq.On("GetClientID").Return("sample-client")
		mockAuthReq.On("RequiresLogin", mock.AnythingOfType("time.Time")).Return(false)
		mockOIDCProvider.On("LoginRequestByID", mock.Anything, "SAMPLEREQUESTID").Return(mockAuthReq, nil)
		mockDB.On("GetOIDCClientByID", mock.Anything, "sample-client").Return(nil, errors.New("oops"))

		r := buildTestRequest(t, e, sampleNonAdminUser, withLoginTime(now))
		r.URL = &url.URL{
			RawQuery: "request_id=SAMPLEREQUESTID",
		}
		w := httptest.NewRecorder()

		e.HandleOIDCLogin(w, r)

		resp := w.Result()

		assert.Equal(t, http.StatusInternalServerError, resp.StatusCode)
	})

	t.Run("client retrieval error", func(t *testing.T) {
		_, mockDB, _, _, _, _, mockOIDCProvider, e := makeTestEnv(t)

		mockAuthReq := mocks.NewMockLoginRequest(t)

		now := time.Now()

		mockAuthReq.On("GetClientID").Return("sample-client")
		mockAuthReq.On("RequiresLogin", mock.AnythingOfType("time.Time")).Return(false)
		mockOIDCProvider.On("LoginRequestByID", mock.Anything, "SAMPLEREQUESTID").Return(mockAuthReq, nil)
		mockDB.On("GetOIDCClientByID", mock.Anything, "sample-client").Return(nil, nil)

		r := buildTestRequest(t, e, sampleNonAdminUser, withLoginTime(now))
		r.URL = &url.URL{
			RawQuery: "request_id=SAMPLEREQUESTID",
		}
		w := httptest.NewRecorder()

		e.HandleOIDCLogin(w, r)

		resp := w.Result()

		assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	})

	t.Run("happy case (with specific roles)", func(t *testing.T) {
		_, mockDB, _, _, _, _, mockOIDCProvider, e := makeTestEnv(t)

		mockAuthReq := mocks.NewMockLoginRequest(t)

		now := time.Now()

		mockAuthReq.On("GetClientID").Return("sample-client")
		mockAuthReq.On("GetID").Return("SAMPLEREQUESTID")
		mockAuthReq.On("RequiresLogin", mock.AnythingOfType("time.Time")).Return(false)
		mockOIDCProvider.On("LoginRequestByID", mock.Anything, "SAMPLEREQUESTID").Return(mockAuthReq, nil)
		mockDB.On("GetOIDCClientByID", mock.Anything, "sample-client").Return(&model.Client{
			ID:            "sample-client",
			Enabled:       true,
			AllowAllUsers: false,
			AllowedRoles:  []string{"a", "bb"},
		}, nil)
		mockOIDCProvider.On("CompleteAuthRequest", "SAMPLEREQUESTID", sampleNonAdminUser.Id, now, []string(nil)).Return(nil)

		r := buildTestRequest(t, e, sampleNonAdminUser, withLoginTime(now))
		r.URL = &url.URL{
			RawQuery: "request_id=SAMPLEREQUESTID",
		}
		w := httptest.NewRecorder()

		e.HandleOIDCLogin(w, r)

		resp := w.Result()

		assert.Equal(t, http.StatusFound, resp.StatusCode)

		redirectTo, err := resp.Location()
		require.NoError(t, err)

		assert.Equal(t, "/oidc/authorize/callback", redirectTo.Path)
		assert.Equal(t, "id=SAMPLEREQUESTID", redirectTo.RawQuery)
	})

	t.Run("deny access to user that does not have the proper roles", func(t *testing.T) {
		_, mockDB, _, _, _, _, mockOIDCProvider, e := makeTestEnv(t)

		mockAuthReq := mocks.NewMockLoginRequest(t)

		now := time.Now()

		mockAuthReq.On("GetClientID").Return("sample-client")
		mockAuthReq.On("RequiresLogin", mock.AnythingOfType("time.Time")).Return(false)
		mockOIDCProvider.On("LoginRequestByID", mock.Anything, "SAMPLEREQUESTID").Return(mockAuthReq, nil)
		mockDB.On("GetOIDCClientByID", mock.Anything, "sample-client").Return(&model.Client{
			ID:            "sample-client",
			Enabled:       true,
			AllowAllUsers: false,
			AllowedRoles:  []string{"aa", "bb"},
		}, nil)
		mockOIDCProvider.On("DenyAuthRequest", mock.Anything, mock.Anything, mockAuthReq)

		r := buildTestRequest(t, e, sampleNonAdminUser, withLoginTime(now))
		r.URL = &url.URL{
			RawQuery: "request_id=SAMPLEREQUESTID",
		}
		w := httptest.NewRecorder()

		e.HandleOIDCLogin(w, r)

		// we can't assert anything on the response here because the OIDC Provider will do all the OIDC
		// response stuff and we just mock it here...so we just make sure the mock was called and leave
		// it at that
	})

	t.Run("completing the auth request fails", func(t *testing.T) {
		_, mockDB, _, _, _, _, mockOIDCProvider, e := makeTestEnv(t)

		mockAuthReq := mocks.NewMockLoginRequest(t)

		now := time.Now()

		mockAuthReq.On("GetClientID").Return("sample-client")
		mockAuthReq.On("GetID").Return("SAMPLEREQUESTID")
		mockAuthReq.On("RequiresLogin", mock.AnythingOfType("time.Time")).Return(false)
		mockOIDCProvider.On("LoginRequestByID", mock.Anything, "SAMPLEREQUESTID").Return(mockAuthReq, nil)
		mockDB.On("GetOIDCClientByID", mock.Anything, "sample-client").Return(&model.Client{
			ID:            "sample-client",
			Enabled:       true,
			AllowAllUsers: false,
			AllowedRoles:  []string{"a", "bb"},
		}, nil)
		mockOIDCProvider.On("CompleteAuthRequest", "SAMPLEREQUESTID", sampleNonAdminUser.Id, now, []string(nil)).Return(errors.New("oops"))

		r := buildTestRequest(t, e, sampleNonAdminUser, withLoginTime(now))
		r.URL = &url.URL{
			RawQuery: "request_id=SAMPLEREQUESTID",
		}
		w := httptest.NewRecorder()

		e.HandleOIDCLogin(w, r)

		resp := w.Result()

		assert.Equal(t, http.StatusInternalServerError, resp.StatusCode)

	})
}
