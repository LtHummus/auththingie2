package handlers

import (
	"bytes"
	"encoding/base64"
	"errors"
	"html"
	"image"
	_ "image/png"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/lthummus/auththingie2/internal/loginlimit"
	session2 "github.com/lthummus/auththingie2/internal/middlewares/session"
	"github.com/lthummus/auththingie2/internal/notices"
	"github.com/lthummus/auththingie2/internal/render"
	totp2 "github.com/lthummus/auththingie2/internal/totp"
	"github.com/lthummus/auththingie2/internal/user"
)

var (
	dataURLRegex          = regexp.MustCompile(`data:image/png;base64,(.*?)"`)
	qrCodeDataRegex       = regexp.MustCompile(`^otpauth://totp/AuthThingie:regularuser\?algorithm=SHA1&digits=6&issuer=AuthThingie&period=30&secret=([A-Z0-9]{32})$`)
	enrollmentTicketRegex = regexp.MustCompile(`<input type="hidden" name="totp-enrollment-ticket" value="(.*)" />`)
	loginTicketRegex      = regexp.MustCompile(`<input type="hidden" name="totp-login-ticket" value="(.*)" />`)
)

func buildEnrollmentTicket(t *testing.T, e *Env, userID string, seed string, expiration time.Time) string {
	et := totp2.EnrollmentTicket{
		UserID:     userID,
		Seed:       seed,
		Expiration: expiration,
	}
	encoded, err := e.TOTPCodec.EncodeEnrollmentTicket(et)
	require.NoError(t, err)

	return encoded
}

func buildLoginTicket(t *testing.T, e *Env, userID string, redirectURI string, expiration time.Time) string {
	lt := totp2.LoginTicket{
		UserID:      userID,
		RedirectURI: redirectURI,
		Expiration:  expiration,
	}

	encoded, err := e.TOTPCodec.EncodeLoginTicket(lt)
	require.NoError(t, err)

	return encoded
}

func TestEnv_HandleTOTPValidation(t *testing.T) {
	render.Init()

	t.Run("error if no validation data found", func(t *testing.T) {
		_, _, _, _, _, _, _, e := makeTestEnv(t)

		r := makeTestRequest(t, http.MethodGet, "/totp", nil)
		w := httptest.NewRecorder()

		e.BuildRouter().ServeHTTP(w, r)

		assert.Equal(t, http.StatusBadRequest, w.Result().StatusCode)
	})

	t.Run("database error", func(t *testing.T) {
		_, db, ll, _, ruriv, _, _, e := makeTestEnv(t)

		ll.On("IsAccountLocked", "totp_ip|192.0.2.1").Return(false)
		ll.On("IsAccountLocked", "totp_user_guid|test-user").Return(false)
		db.On("GetUserByGuid", mock.Anything, "test-user").Return(nil, errors.New("whoops"))
		ruriv.On("Sanitize", "").Return("/", true)

		v := url.Values{}
		v.Add(totpLoginTicketFieldName, buildLoginTicket(t, e, "test-user", "", time.Now().Add(5*time.Minute)))
		v.Add("totp-code", "000000")

		r := makeTestRequest(t, http.MethodPost, "/totp", strings.NewReader(v.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()

		e.BuildRouter().ServeHTTP(w, r)

		assert.Equal(t, http.StatusInternalServerError, w.Result().StatusCode)
		assert.Contains(t, w.Body.String(), "database error")
	})

	t.Run("user not found error", func(t *testing.T) {
		_, db, ll, _, ruriv, _, _, e := makeTestEnv(t)

		ll.On("IsAccountLocked", "totp_ip|192.0.2.1").Return(false)
		ll.On("IsAccountLocked", "totp_user_guid|test-user").Return(false)
		db.On("GetUserByGuid", mock.Anything, "test-user").Return(nil, nil)
		ruriv.On("Sanitize", "").Return("/", true)

		v := url.Values{}
		v.Add(totpLoginTicketFieldName, buildLoginTicket(t, e, "test-user", "", time.Now().Add(5*time.Minute)))
		v.Add("totp-code", "000000")

		r := makeTestRequest(t, http.MethodPost, "/totp", strings.NewReader(v.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()

		e.BuildRouter().ServeHTTP(w, r)

		assert.Equal(t, http.StatusNotFound, w.Result().StatusCode)
		assert.Contains(t, w.Body.String(), "user not found")
	})

	t.Run("no TOTP set", func(t *testing.T) {
		_, db, ll, _, ruriv, _, _, e := makeTestEnv(t)

		ll.On("IsAccountLocked", "totp_ip|192.0.2.1").Return(false)
		ll.On("IsAccountLocked", "totp_user_guid|test-user").Return(false)
		db.On("GetUserByGuid", mock.Anything, "test-user").Return(&user.User{
			Id:       "test-user",
			Username: "testuser",
			TOTPSeed: nil,
		}, nil)
		ruriv.On("Sanitize", "").Return("/", true)

		v := url.Values{}
		v.Add("totp-code", "000000")
		v.Add(totpLoginTicketFieldName, buildLoginTicket(t, e, "test-user", "", time.Now().Add(5*time.Minute)))

		r := makeTestRequest(t, http.MethodPost, "/totp", strings.NewReader(v.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()

		e.BuildRouter().ServeHTTP(w, r)

		assert.Equal(t, http.StatusInternalServerError, w.Result().StatusCode)
		assert.Contains(t, w.Body.String(), "tried to validate totp for user that does not have it enabled")
	})

	t.Run("expired TOTP ticket", func(t *testing.T) {
		_, _, _, _, _, _, _, e := makeTestEnv(t)

		v := url.Values{}
		v.Add(totpLoginTicketFieldName, buildLoginTicket(t, e, "test-user", "", time.Now().Add(-5*time.Minute)))
		v.Add("totp-code", "000000")

		r := makeTestRequest(t, http.MethodPost, "/totp", strings.NewReader(v.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()

		e.BuildRouter().ServeHTTP(w, r)

		assert.Equal(t, http.StatusForbidden, w.Result().StatusCode)
		assert.Contains(t, w.Body.String(), "expired")

		// make sure no session data was written
		assert.Len(t, w.Result().Cookies(), 0)
	})

	t.Run("IP is banned at outset", func(t *testing.T) {
		_, _, ll, _, ruriv, _, _, e := makeTestEnv(t)

		ll.On("IsAccountLocked", "totp_ip|192.0.2.1").Return(true)
		ruriv.On("Sanitize", "").Return("/", true)

		v := url.Values{}
		v.Add(totpLoginTicketFieldName, buildLoginTicket(t, e, "test-user", "", time.Now().Add(5*time.Minute)))
		v.Add("totp-code", "000000")

		r := makeTestRequest(t, http.MethodPost, "/totp", strings.NewReader(v.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()

		e.BuildRouter().ServeHTTP(w, r)

		assert.Equal(t, http.StatusOK, w.Result().StatusCode)
		assert.Contains(t, w.Body.String(), "This IP address has failed TOTP validation too many times")
	})

	t.Run("IP becomes banned after bad TOTP", func(t *testing.T) {
		_, db, ll, _, ruriv, _, _, e := makeTestEnv(t)

		ll.On("IsAccountLocked", "totp_ip|192.0.2.1").Return(false)
		ll.On("IsAccountLocked", "totp_user_guid|test-user").Return(false)
		ll.On("MarkFailedAttempt", "totp_ip|192.0.2.1").Return(0, loginlimit.ErrAccountLocked)
		ll.On("MarkFailedAttempt", "totp_user_guid|test-user").Return(4, nil)
		db.On("GetUserByGuid", mock.Anything, "test-user").Return(&user.User{
			Id:       "test-user",
			Username: "testuser",
			TOTPSeed: &sampleTOTPSeed,
		}, nil)
		ruriv.On("Sanitize", "").Return("/", true)

		v := url.Values{}
		v.Add(totpLoginTicketFieldName, buildLoginTicket(t, e, "test-user", "", time.Now().Add(5*time.Minute)))
		v.Add("totp-code", "000000")

		r := makeTestRequest(t, http.MethodPost, "/totp", strings.NewReader(v.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()

		e.BuildRouter().ServeHTTP(w, r)

		assert.Equal(t, http.StatusOK, w.Result().StatusCode)
		assert.Contains(t, w.Body.String(), "This IP address has failed TOTP validation too many times")
	})

	t.Run("user becomes locked after wrong TOTP", func(t *testing.T) {
		_, db, ll, _, ruriv, _, _, e := makeTestEnv(t)

		ll.On("IsAccountLocked", "totp_ip|192.0.2.1").Return(false)
		ll.On("IsAccountLocked", "totp_user_guid|test-user").Return(false)
		ll.On("MarkFailedAttempt", "totp_ip|192.0.2.1").Return(4, nil)
		ll.On("MarkFailedAttempt", "totp_user_guid|test-user").Return(0, loginlimit.ErrAccountLocked)
		db.On("GetUserByGuid", mock.Anything, "test-user").Return(&user.User{
			Id:       "test-user",
			Username: "testuser",
			TOTPSeed: &sampleTOTPSeed,
		}, nil)
		ruriv.On("Sanitize", "").Return("/", true)

		v := url.Values{}
		v.Add(totpLoginTicketFieldName, buildLoginTicket(t, e, "test-user", "", time.Now().Add(5*time.Minute)))
		v.Add("totp-code", "000000")

		r := makeTestRequest(t, http.MethodPost, "/totp", strings.NewReader(v.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()

		e.BuildRouter().ServeHTTP(w, r)

		assert.Equal(t, http.StatusOK, w.Result().StatusCode)
		assert.Contains(t, w.Body.String(), "Incorrect TOTP Code. This account has been temporarily locked due to too many TOTP failures")
	})

	t.Run("wrong TOTP given", func(t *testing.T) {
		_, db, ll, _, ruriv, _, _, e := makeTestEnv(t)

		ll.On("IsAccountLocked", "totp_ip|192.0.2.1").Return(false)
		ll.On("IsAccountLocked", "totp_user_guid|test-user").Return(false)
		ll.On("MarkFailedAttempt", "totp_ip|192.0.2.1").Return(4, nil)
		ll.On("MarkFailedAttempt", "totp_user_guid|test-user").Return(4, nil)
		db.On("GetUserByGuid", mock.Anything, "test-user").Return(&user.User{
			Id:       "test-user",
			Username: "testuser",
			TOTPSeed: &sampleTOTPSeed,
		}, nil)
		ruriv.On("Sanitize", "").Return("/", true)

		v := url.Values{}
		v.Add(totpLoginTicketFieldName, buildLoginTicket(t, e, "test-user", "", time.Now().Add(5*time.Minute)))
		v.Add("totp-code", "000000")

		r := makeTestRequest(t, http.MethodPost, "/totp", strings.NewReader(v.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()

		e.BuildRouter().ServeHTTP(w, r)

		assert.Equal(t, http.StatusOK, w.Result().StatusCode)
		assert.Contains(t, w.Body.String(), "Incorrect TOTP Code")

		// make sure no session data was written
		assert.Len(t, w.Result().Cookies(), 0)
	})

	t.Run("correct TOTP code", func(t *testing.T) {
		_, db, ll, _, ruriv, _, _, e := makeTestEnv(t)

		ll.On("IsAccountLocked", "totp_ip|192.0.2.1").Return(false)
		ll.On("IsAccountLocked", "totp_user_guid|test-user").Return(false)
		ll.On("MarkSuccessfulAttempt", "totp_ip|192.0.2.1")
		ll.On("MarkSuccessfulAttempt", "totp_user_guid|test-user")
		db.On("GetUserByGuid", mock.Anything, "test-user").Return(&user.User{
			Id:       "test-user",
			Username: "testuser",
			TOTPSeed: &sampleTOTPSeed,
		}, nil)
		ruriv.On("Sanitize", "").Return("/", true)

		correctTOTP, err := totp.GenerateCode(sampleTOTPSeed, time.Now())
		require.NoError(t, err)

		v := url.Values{}
		v.Add(totpLoginTicketFieldName, buildLoginTicket(t, e, "test-user", "", time.Now().Add(5*time.Minute)))
		v.Add("totp-code", correctTOTP)

		r := makeTestRequest(t, http.MethodPost, "/totp", strings.NewReader(v.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()

		e.BuildRouter().ServeHTTP(w, r)

		assert.Equal(t, http.StatusFound, w.Result().StatusCode)
		redirectURL, err := w.Result().Location()
		assert.NoError(t, err)
		assert.Equal(t, "/", redirectURL.Path)
		assert.Len(t, w.Result().Cookies(), 1)

		var sess session2.Session
		sc := makeTestSessionCodec()
		err = sc.Decode(session2.SessionCookieName, w.Result().Cookies()[0].Value, &sess)
		assert.NoError(t, err)

		assert.Equal(t, sess.UserID, "test-user")
	})

	t.Run("can't proceed if account is disabled", func(t *testing.T) {
		_, db, ll, _, ruriv, _, _, e := makeTestEnv(t)

		ll.On("IsAccountLocked", "totp_ip|192.0.2.1").Return(false)
		ll.On("IsAccountLocked", "totp_user_guid|test-user").Return(false)
		ll.On("MarkSuccessfulAttempt", "totp_ip|192.0.2.1")
		ll.On("MarkSuccessfulAttempt", "totp_user_guid|test-user")
		db.On("GetUserByGuid", mock.Anything, "test-user").Return(&user.User{
			Id:       "test-user",
			Username: "testuser",
			TOTPSeed: &sampleTOTPSeed,
			Disabled: true,
		}, nil)
		ruriv.On("Sanitize", "").Return("/", true)

		correctTOTP, err := totp.GenerateCode(sampleTOTPSeed, time.Now())
		require.NoError(t, err)

		v := url.Values{}
		v.Add("totp-code", correctTOTP)
		v.Add(totpLoginTicketFieldName, buildLoginTicket(t, e, "test-user", "", time.Now().Add(5*time.Minute)))

		r := makeTestRequest(t, http.MethodPost, "/totp", strings.NewReader(v.Encode()))

		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()

		e.BuildRouter().ServeHTTP(w, r)

		assert.Equal(t, http.StatusOK, w.Result().StatusCode)
		assert.Contains(t, w.Body.String(), "Error: Account is disabled")
		assert.Empty(t, w.Result().Cookies())
	})

	t.Run("correct TOTP code with redirect", func(t *testing.T) {
		_, db, ll, _, ruriv, _, _, e := makeTestEnv(t)

		ll.On("IsAccountLocked", "totp_ip|192.0.2.1").Return(false)
		ll.On("IsAccountLocked", "totp_user_guid|test-user").Return(false)
		ll.On("MarkSuccessfulAttempt", "totp_ip|192.0.2.1")
		ll.On("MarkSuccessfulAttempt", "totp_user_guid|test-user")
		db.On("GetUserByGuid", mock.Anything, "test-user").Return(&user.User{
			Id:       "test-user",
			Username: "testuser",
			TOTPSeed: &sampleTOTPSeed,
		}, nil)
		ruriv.On("Sanitize", "https://test.example.com/something").Return("https://test.example.com/something", false)

		correctTOTP, err := totp.GenerateCode(sampleTOTPSeed, time.Now())
		require.NoError(t, err)

		v := url.Values{}
		v.Add("totp-code", correctTOTP)
		v.Add(totpLoginTicketFieldName, buildLoginTicket(t, e, "test-user", "https://test.example.com/something", time.Now().Add(5*time.Minute)))

		r := makeTestRequest(t, http.MethodPost, "/totp", strings.NewReader(v.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()

		e.BuildRouter().ServeHTTP(w, r)

		assert.Equal(t, http.StatusFound, w.Result().StatusCode)
		redirectURL, err := w.Result().Location()
		assert.NoError(t, err)
		assert.Equal(t, "https", redirectURL.Scheme)
		assert.Equal(t, "test.example.com", redirectURL.Host)
		assert.Equal(t, "/something", redirectURL.Path)

		assert.Len(t, w.Result().Cookies(), 1)
	})

	t.Run("correct TOTP, has messages, non admin", func(t *testing.T) {
		t.Cleanup(func() {
			notices.Reset()
		})

		notices.AddMessage("test", "this is a test message")
		_, db, ll, _, ruriv, _, _, e := makeTestEnv(t)

		ll.On("IsAccountLocked", "totp_ip|192.0.2.1").Return(false)
		ll.On("IsAccountLocked", "totp_user_guid|test-user").Return(false)
		ll.On("MarkSuccessfulAttempt", "totp_ip|192.0.2.1")
		ll.On("MarkSuccessfulAttempt", "totp_user_guid|test-user")
		db.On("GetUserByGuid", mock.Anything, "test-user").Return(&user.User{
			Id:       "test-user",
			Username: "testuser",
			TOTPSeed: &sampleTOTPSeed,
		}, nil)
		ruriv.On("Sanitize", "https://test.example.com/something").Return("https://test.example.com/something", false)

		correctTOTP, err := totp.GenerateCode(sampleTOTPSeed, time.Now())
		require.NoError(t, err)

		v := url.Values{}
		v.Add("totp-code", correctTOTP)
		v.Add(totpLoginTicketFieldName, buildLoginTicket(t, e, "test-user", "https://test.example.com/something", time.Now().Add(5*time.Minute)))

		r := makeTestRequest(t, http.MethodPost, "/totp", strings.NewReader(v.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()

		e.BuildRouter().ServeHTTP(w, r)

		assert.Equal(t, http.StatusFound, w.Result().StatusCode)
		redirectURL, err := w.Result().Location()
		assert.NoError(t, err)
		assert.Equal(t, "https", redirectURL.Scheme)
		assert.Equal(t, "test.example.com", redirectURL.Host)
		assert.Equal(t, "/something", redirectURL.Path)

		assert.Len(t, w.Result().Cookies(), 1)
	})

	t.Run("correct TOTP, has messages, yes admin", func(t *testing.T) {
		t.Cleanup(func() {
			notices.Reset()
		})

		notices.AddMessage("test", "this is a test message")
		_, db, ll, _, ruriv, _, _, e := makeTestEnv(t)

		ll.On("IsAccountLocked", "totp_ip|192.0.2.1").Return(false)
		ll.On("IsAccountLocked", "totp_user_guid|sampleadmin").Return(false)
		ll.On("MarkSuccessfulAttempt", "totp_ip|192.0.2.1")
		ll.On("MarkSuccessfulAttempt", "totp_user_guid|sampleadmin")
		db.On("GetUserByGuid", mock.Anything, "sampleadmin").Return(&user.User{
			Id:       "sampleadmin",
			Username: "sampleadmin",
			TOTPSeed: &sampleTOTPSeed,
			Admin:    true,
		}, nil)
		ruriv.On("Sanitize", "https://test.example.com/something").Return("https://test.example.com/something", false)

		correctTOTP, err := totp.GenerateCode(sampleTOTPSeed, time.Now())
		require.NoError(t, err)

		v := url.Values{}
		v.Add("totp-code", correctTOTP)
		v.Add(totpLoginTicketFieldName, buildLoginTicket(t, e, "sampleadmin", "https://test.example.com/something", time.Now().Add(5*time.Minute)))

		r := makeTestRequest(t, http.MethodPost, "/totp", strings.NewReader(v.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()

		e.BuildRouter().ServeHTTP(w, r)

		assert.Equal(t, http.StatusFound, w.Result().StatusCode)
		redirectURL, err := w.Result().Location()
		assert.NoError(t, err)
		assert.Equal(t, "/admin/notices", redirectURL.Path)

		assert.Len(t, w.Result().Cookies(), 1)
	})

}

func TestEnv_HandleTOTPDisable(t *testing.T) {
	render.Init()

	t.Run("CSRF detection", func(t *testing.T) {
		_, _, _, _, _, _, _, e := makeTestEnv(t)

		r := makeTestRequest(t, http.MethodPost, "/disable_totp", nil)
		r.Header.Set("Sec-Fetch-Site", "cross-site")
		w := httptest.NewRecorder()

		e.BuildRouter().ServeHTTP(w, r)

		assert.Equal(t, http.StatusForbidden, w.Result().StatusCode)
		assert.Contains(t, w.Body.String(), "cross-origin request detected from Sec-Fetch-Site header")
	})

	t.Run("not logged in", func(t *testing.T) {
		_, _, _, _, _, _, _, e := makeTestEnv(t)

		r := makeTestRequest(t, http.MethodPost, "/disable_totp", nil)
		w := httptest.NewRecorder()

		e.BuildRouter().ServeHTTP(w, r)

		assert.Equal(t, http.StatusUnauthorized, w.Result().StatusCode)
		assert.Contains(t, w.Body.String(), "you must be logged in to do this")
	})

	t.Run("already has totp disabled", func(t *testing.T) {
		_, db, _, _, _, _, _, e := makeTestEnv(t)

		r := makeTestRequest(t, http.MethodPost, "/disable_totp", nil, withUser(sampleNonAdminUser, db))
		w := httptest.NewRecorder()

		e.BuildRouter().ServeHTTP(w, r)

		assert.Equal(t, http.StatusOK, w.Result().StatusCode)
		assert.Contains(t, w.Body.String(), "totp is already disabled")
	})

	t.Run("db write error", func(t *testing.T) {
		_, db, _, _, _, _, _, e := makeTestEnv(t)

		db.On("SaveUser", mock.Anything, mock.AnythingOfType("*user.User")).Return(errors.New("30 rock is a pretty good show"))

		r := makeTestRequest(t, http.MethodPost, "/disable_totp", nil, withUser(sampleNonAdminWithTOTP, db))
		w := httptest.NewRecorder()

		e.BuildRouter().ServeHTTP(w, r)

		assert.Equal(t, http.StatusOK, w.Result().StatusCode)
		assert.Contains(t, w.Body.String(), "could not save updated user to database")
	})

	t.Run("everything is ok", func(t *testing.T) {
		_, db, _, _, _, _, _, e := makeTestEnv(t)

		db.On("SaveUser", mock.Anything, mock.AnythingOfType("*user.User")).Return(nil)

		r := makeTestRequest(t, http.MethodPost, "/disable_totp", nil, withUser(sampleNonAdminWithTOTP, db))
		w := httptest.NewRecorder()

		e.BuildRouter().ServeHTTP(w, r)

		assert.Equal(t, http.StatusOK, w.Result().StatusCode)
		assert.Contains(t, w.Body.String(), "You currently have TOTP <strong>disabled</strong>.")

		updatedUser := db.Mock.Calls[1].Arguments[1].(*user.User)
		assert.Nil(t, updatedUser.TOTPSeed)
		assert.False(t, updatedUser.TOTPEnabled())
	})
}

func TestEnv_HandleTOTPSetup(t *testing.T) {
	render.Init()

	t.Run("setup -- not logged in", func(t *testing.T) {
		_, _, _, _, _, _, _, e := makeTestEnv(t)

		r := makeTestRequest(t, http.MethodGet, "/enable_totp", nil)
		w := httptest.NewRecorder()

		e.BuildRouter().ServeHTTP(w, r)

		assert.Equal(t, http.StatusUnauthorized, w.Result().StatusCode)
	})

	t.Run("setup -- already enrolled", func(t *testing.T) {
		_, db, _, _, _, _, _, e := makeTestEnv(t)

		r := makeTestRequest(t, http.MethodGet, "/enable_totp", nil, withUser(sampleNonAdminWithTOTP, db))
		w := httptest.NewRecorder()

		e.BuildRouter().ServeHTTP(w, r)

		assert.Equal(t, http.StatusBadRequest, w.Result().StatusCode)
		assert.Contains(t, w.Body.String(), "you already have totp enabled")
	})

	// TODO: already have enrollment data

	t.Run("enrollment data generated", func(t *testing.T) {
		_, db, _, _, _, _, _, e := makeTestEnv(t)

		r := makeTestRequest(t, http.MethodGet, "/enable_totp", nil, withUser(sampleNonAdminUser, db))
		w := httptest.NewRecorder()

		e.BuildRouter().ServeHTTP(w, r)

		assert.Equal(t, http.StatusOK, w.Result().StatusCode)

		// pull the data URL out of the HTML body
		matches := dataURLRegex.FindStringSubmatch(w.Body.String())
		assert.Len(t, matches, 2)

		qrCodeDataURL := html.UnescapeString(matches[1])
		qrCodeImageBytes, err := base64.StdEncoding.DecodeString(qrCodeDataURL)
		assert.NoError(t, err)

		// decode the QR code from the page
		img, format, err := image.Decode(bytes.NewReader(qrCodeImageBytes))
		assert.NoError(t, err)
		assert.Equal(t, "png", format)

		bmp, err := gozxing.NewBinaryBitmapFromImage(img)
		assert.NoError(t, err)

		data, err := qrcode.NewQRCodeReader().Decode(bmp, nil)
		assert.NoError(t, err)

		// make sure the data url from the QR code matches the TOTP enrollment scheme
		assert.Regexp(t, qrCodeDataRegex, data.String())

		// pull the TOTP secret from the qr code
		qrMatches := qrCodeDataRegex.FindStringSubmatch(data.String())
		assert.Len(t, qrMatches, 2)

		ticketMatches := enrollmentTicketRegex.FindStringSubmatch(w.Body.String())
		assert.Len(t, ticketMatches, 2)

		et, err := e.TOTPCodec.DecodeEnrollmentTicket(ticketMatches[1])
		assert.NoError(t, err)

		assert.Equal(t, et.Seed, qrMatches[1])
		assert.Equal(t, sampleNonAdminUser.Id, et.UserID)
	})

	t.Run("patch -- return a 404", func(t *testing.T) {
		_, _, _, _, _, _, _, e := makeTestEnv(t)

		r := makeTestRequest(t, http.MethodPatch, "/enable_totp", nil)
		w := httptest.NewRecorder()

		e.BuildRouter().ServeHTTP(w, r)

		assert.Equal(t, http.StatusNotFound, w.Result().StatusCode)
	})

	t.Run("post -- csrf detection", func(t *testing.T) {
		_, _, _, _, _, _, _, e := makeTestEnv(t)

		r := makeTestRequest(t, http.MethodPost, "/enable_totp", nil)
		r.Header.Set("Origin", "https://bad.example.com")
		r.Header.Set("Host", "example.com")
		w := httptest.NewRecorder()

		e.BuildRouter().ServeHTTP(w, r)

		assert.Equal(t, http.StatusForbidden, w.Result().StatusCode)
		assert.Contains(t, w.Body.String(), "cross-origin request detected, and/or browser is out of date: Sec-Fetch-Site is missing, and Origin does not match Host")
	})

	t.Run("post -- invalid session data", func(t *testing.T) {
		_, _, _, _, _, _, _, e := makeTestEnv(t)

		r := makeTestRequest(t, http.MethodPost, "/enable_totp", nil)
		w := httptest.NewRecorder()

		e.BuildRouter().ServeHTTP(w, r)

		assert.Equal(t, http.StatusBadRequest, w.Result().StatusCode)
		assert.Contains(t, w.Body.String(), "no enrollment ticket in request")
	})

	t.Run("post -- invalid ticket", func(t *testing.T) {
		_, _, _, _, _, _, _, e := makeTestEnv(t)

		q := url.Values{}
		q.Set(totpEnrollmentTicketFieldName, "abcdefghijklmnopqrstuvwxyz")

		r := makeTestRequest(t, http.MethodPost, "/enable_totp", strings.NewReader(q.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()

		e.BuildRouter().ServeHTTP(w, r)

		assert.Equal(t, http.StatusBadRequest, w.Result().StatusCode)
		assert.Contains(t, w.Body.String(), "enrollment ticket is not decodable")
	})

	t.Run("post -- expired ticket", func(t *testing.T) {
		_, db, _, _, _, _, _, e := makeTestEnv(t)

		q := url.Values{}
		q.Set(totpEnrollmentTicketFieldName, buildEnrollmentTicket(t, e, sampleNonAdminUser.Id, "AAAAAAAAAA", time.Now().Add(-5*time.Minute)))

		r := makeTestRequest(t, http.MethodPost, "/enable_totp", strings.NewReader(q.Encode()), withUser(sampleNonAdminUser, db))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()

		e.BuildRouter().ServeHTTP(w, r)

		assert.Equal(t, http.StatusOK, w.Result().StatusCode)
		assert.Contains(t, w.Body.String(), "Error: TOTP Enrollment Has Expired")

		// check that a new ticket has been issued
		ticketMatches := enrollmentTicketRegex.FindStringSubmatch(w.Body.String())
		assert.Len(t, ticketMatches, 2)

		newTicket, err := e.TOTPCodec.DecodeEnrollmentTicket(ticketMatches[1])
		assert.NoError(t, err)

		assert.Equal(t, sampleNonAdminUser.Id, newTicket.UserID)
		assert.WithinDuration(t, time.Now().Add(5*time.Minute), newTicket.Expiration, time.Second)
		assert.NotEqual(t, "AAAAAAAAAA", newTicket.Seed)
	})

	t.Run("post -- mismatched user ticket", func(t *testing.T) {
		_, db, _, _, _, _, _, e := makeTestEnv(t)

		code, err := totp.GenerateCode(sampleTOTPSeed, time.Now())
		assert.NoError(t, err)

		q := url.Values{}
		q.Set(totpEnrollmentTicketFieldName, buildEnrollmentTicket(t, e, "invalid-id", sampleTOTPSeed, time.Now().Add(5*time.Minute)))
		q.Set("totp-code", code)

		r := makeTestRequest(t, http.MethodPost, "/enable_totp", strings.NewReader(q.Encode()), withUser(sampleNonAdminUser, db))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()

		e.BuildRouter().ServeHTTP(w, r)

		assert.Equal(t, http.StatusForbidden, w.Result().StatusCode)
		assert.Contains(t, w.Body.String(), "this is not your enrollment ticket")
	})

	t.Run("post -- submitted code missing", func(t *testing.T) {
		_, db, _, _, _, _, _, e := makeTestEnv(t)

		q := url.Values{}
		q.Set(totpEnrollmentTicketFieldName, buildEnrollmentTicket(t, e, sampleNonAdminUser.Id, sampleTOTPSeed, time.Now().Add(5*time.Minute)))

		r := makeTestRequest(t, http.MethodPost, "/enable_totp", strings.NewReader(q.Encode()), withUser(sampleNonAdminUser, db))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		w := httptest.NewRecorder()

		e.BuildRouter().ServeHTTP(w, r)

		assert.Equal(t, http.StatusOK, w.Result().StatusCode)
		assert.Contains(t, w.Body.String(), "Error: TOTP Code Can Not Be Blank")

		// make sure the ticket is still good
		ticketMatches := enrollmentTicketRegex.FindStringSubmatch(w.Body.String())
		assert.Len(t, ticketMatches, 2)

		ticket, err := e.TOTPCodec.DecodeEnrollmentTicket(ticketMatches[1])
		assert.NoError(t, err)

		assert.Equal(t, sampleNonAdminUser.Id, ticket.UserID)
		assert.Equal(t, sampleTOTPSeed, ticket.Seed)
	})

	t.Run("post -- incorrect totp code", func(t *testing.T) {
		_, db, _, _, _, _, _, e := makeTestEnv(t)

		v := url.Values{}
		v.Set(totpEnrollmentTicketFieldName, buildEnrollmentTicket(t, e, sampleNonAdminUser.Id, "AAAAAAAAAA", time.Now().Add(5*time.Minute)))
		v.Add("totp-code", "000000")

		r := makeTestRequest(t, http.MethodPost, "/enable_totp", strings.NewReader(v.Encode()), withUser(sampleNonAdminUser, db))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()

		e.BuildRouter().ServeHTTP(w, r)

		assert.Equal(t, http.StatusOK, w.Result().StatusCode)
		assert.Contains(t, w.Body.String(), "Error: Incorrect TOTP Code")
	})

	t.Run("post -- database error on write", func(t *testing.T) {
		_, db, _, _, _, _, _, e := makeTestEnv(t)

		db.On("UpdateTOTPSeed", mock.Anything, sampleNonAdminUser.Id, sampleTOTPSeed).Return(errors.New("bad bad bad"))

		code, err := totp.GenerateCode(sampleTOTPSeed, time.Now())
		assert.NoError(t, err)

		v := url.Values{}
		v.Add("totp-code", code)
		v.Add(totpEnrollmentTicketFieldName, buildEnrollmentTicket(t, e, sampleNonAdminUser.Id, sampleTOTPSeed, time.Now().Add(5*time.Minute)))

		r := makeTestRequest(t, http.MethodPost, "/enable_totp", strings.NewReader(v.Encode()), withUser(sampleNonAdminUser, db))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()

		e.BuildRouter().ServeHTTP(w, r)

		assert.Equal(t, http.StatusInternalServerError, w.Result().StatusCode)
		assert.Contains(t, w.Body.String(), "could not update totp secret in database")
	})

	t.Run("post -- everything ok", func(t *testing.T) {
		_, db, _, _, _, _, _, e := makeTestEnv(t)

		db.On("UpdateTOTPSeed", mock.Anything, sampleNonAdminUser.Id, sampleTOTPSeed).Return(nil)

		code, err := totp.GenerateCode(sampleTOTPSeed, time.Now())
		assert.NoError(t, err)

		v := url.Values{}
		v.Add("totp-code", code)
		v.Add(totpEnrollmentTicketFieldName, buildEnrollmentTicket(t, e, sampleNonAdminUser.Id, sampleTOTPSeed, time.Now().Add(5*time.Minute)))

		r := makeTestRequest(t, http.MethodPost, "/enable_totp", strings.NewReader(v.Encode()), withUser(sampleNonAdminUser, db))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()

		e.BuildRouter().ServeHTTP(w, r)

		assert.Equal(t, http.StatusFound, w.Result().StatusCode)
		redirectURL, err := w.Result().Location()
		assert.NoError(t, err)
		assert.Equal(t, "/edit_self", redirectURL.Path)
	})

}
