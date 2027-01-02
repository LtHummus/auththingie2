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
	req, err := e.OIDCProvider.LoginRequestByID(r.Context(), requestID)
	if err != nil {
		log.Warn().Err(err).Str("request_id", requestID).Msg("could not get OIDC auth request")
		http.Error(w, "could not get OIDC auth request", http.StatusNotFound)
		return
	}

	sess := session.GetSessionFromRequest(r)
	if sess.UserID == "" || req.RequiresLogin(sess.LoginTime) {
		v := url.Values{}

		v.Set(redirectURLParam, fmt.Sprintf("%s/oidc/login?request_id=%s", e.Configuration.GetString(config.ConfigKeyServerAuthURL), req.GetID()))
		http.Redirect(w, r, fmt.Sprintf("%s/login?%s", e.Configuration.GetString(config.ConfigKeyServerAuthURL), v.Encode()), http.StatusFound)
		return
	}

	user := session.GetUserFromRequest(r)
	if user == nil || user.Id != sess.UserID {
		log.Error().Str("session_user_id", sess.UserID).Msg("session and user mismatch, wtf!?")
		http.Error(w, "session and user mismatch", http.StatusInternalServerError)
		return
	}

	log.Debug().Str("client_id", req.GetClientID()).Str("user_id", user.Id).Str("username", user.Username).Msg("checking client access for user")
	client, err := e.Database.GetOIDCClientByID(r.Context(), req.GetClientID())
	if err != nil {
		log.Error().Str("client_id", req.GetClientID()).Msg("could not get client id info from database")
		http.Error(w, "could not get client info from database", http.StatusInternalServerError)
		return
	}
	if client == nil || !client.Enabled {
		log.Warn().Str("client_id", req.GetClientID()).Msg("client unknown or disabled")
		http.Error(w, "client unknown or disabled", http.StatusNotFound)
		return
	}

	if !client.UserAllowed(user.Roles) {
		e.OIDCProvider.DenyAuthRequest(w, r, req)
		return
	}

	err = e.OIDCProvider.CompleteAuthRequest(req.GetID(), sess.UserID, sess.LoginTime, nil)
	if err != nil {
		log.Warn().Err(err).Msg("could not complete auth request")
		http.Error(w, "could not complete auth request", http.StatusInternalServerError)
		return
	}

	http.Redirect(w, r, fmt.Sprintf("/oidc/authorize/callback?id=%s", url.QueryEscape(req.GetID())), http.StatusFound)
}
