package handlers

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/rs/zerolog/log"

	"github.com/lthummus/auththingie2/internal/config"
	"github.com/lthummus/auththingie2/internal/middlewares/session"
)

func (e *Env) HandleOIDCLogin(w http.ResponseWriter, r *http.Request) {
	requestID := r.FormValue("request_id")
	req, err := e.OIDCProvider.AuthRequestByID(r.Context(), requestID)
	if err != nil {
		log.Warn().Err(err).Str("request_id", requestID).Msg("could not get OIDC auth request")
		http.Error(w, "could not get OIDC auth request", http.StatusInternalServerError)
		return
	}

	sess := session.GetSessionFromRequest(r)
	if sess.UserID == "" {
		v := url.Values{}

		v.Set(redirectURLParam, fmt.Sprintf("%s/oidc/login?request_id=%s", e.Configuration.GetString(config.ConfigKeyServerAuthURL), req.GetID()))
		http.Redirect(w, r, fmt.Sprintf("%s/login?%s", e.Configuration.GetString(config.ConfigKeyServerAuthURL), v.Encode()), http.StatusFound)
		return
	}

	// TODO: check client access here

	err = e.OIDCProvider.CompleteAuthRequest(req.GetID(), sess.UserID, sess.LoginTime, nil)
	if err != nil {
		log.Warn().Err(err).Msg("could not complete auth request")
		http.Error(w, "could not complete auth request", http.StatusInternalServerError)
		return
	}

	http.Redirect(w, r, fmt.Sprintf("/oidc/authorize/callback?id=%s", url.QueryEscape(req.GetID())), http.StatusFound)
}
