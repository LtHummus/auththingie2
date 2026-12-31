package handlers

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/mattn/go-sqlite3"
	"github.com/rs/zerolog/log"

	"github.com/lthummus/auththingie2/internal/config"
	"github.com/lthummus/auththingie2/internal/middlewares/session"
	oidcmodel "github.com/lthummus/auththingie2/internal/oidc/model"
	"github.com/lthummus/auththingie2/internal/render"
	"github.com/lthummus/auththingie2/internal/rules"
	"github.com/lthummus/auththingie2/internal/user"
)

type adminParams struct {
	Users       []*user.AdminListUser
	Rules       []*rules.DisplayableRule
	OIDCEnabled bool
}

type ruleTestParams struct {
	Rule  *rules.Rule
	Error string
}

const MaxTagNameLength = 64

var roleValidationRegex = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

func (e *Env) HandleTestRule(w http.ResponseWriter, r *http.Request) {
	u := session.GetUserFromRequest(r)
	if u == nil || !u.Admin {
		http.Error(w, "you cannot access this page", http.StatusForbidden)
		return
	}

	rawSource := strings.TrimSpace(r.FormValue("source"))
	if rawSource == "" {
		rawSource = "11.11.11.11" // TODO: is this a good idea?
	}

	source := net.ParseIP(rawSource)
	if source == nil {
		log.Warn().Str("ip", rawSource).Msg("invalid source IP given to test")
		render.Render(w, "rule_matched.gohtml", ruleTestParams{
			Error: "Invalid source IP",
		})
		return
	}

	rawURL := strings.TrimSpace(r.FormValue("url"))
	if rawURL == "" {
		render.Render(w, "rule_matched.gohtml", ruleTestParams{
			Error: "URL to test was blank",
		})
		return
	}

	parsedURL, err := url.Parse(rawURL)
	if err != nil {
		log.Warn().Err(err).Str("url", rawURL).Msg("invalid URL to test")
		render.Render(w, "rule_matched.gohtml", ruleTestParams{
			Error: fmt.Sprintf("Invalid URL to test: %s", err.Error()),
		})
		return
	}

	path, _ := rules.NormalizeURI(parsedURL.EscapedPath())

	ri := &rules.RequestInfo{
		Method:      http.MethodGet,
		Protocol:    parsedURL.Scheme,
		Host:        rules.NormalizeHost(parsedURL.Host),
		RequestURI:  path,
		QueryString: parsedURL.RawQuery,
		SourceIP:    source,
	}

	rule := e.Analyzer.MatchesRule(ri)
	render.Render(w, "rule_matched.gohtml", ruleTestParams{
		Rule: rule,
	})
}

type editUserParams struct {
	Error        string
	IsSelf       bool
	User         *user.User
	MissingRoles []string
}

func (e *Env) HandleUserPatchTagsModification(w http.ResponseWriter, r *http.Request) {
	if loggedIn := session.GetUserFromRequest(r); loggedIn == nil || !loggedIn.Admin {
		render.RenderHTMXCompatibleError(w, r, "You must be logged in as admin to do this", "tag-error")
		return
	}

	userId := r.PathValue("userId")
	u, err := e.Database.GetUserByGuid(r.Context(), userId)
	if err != nil {
		log.Error().Err(err).Str("user_id", userId).Msg("could not get user from database")
		render.RenderHTMXCompatibleError(w, r, fmt.Sprintf("Could not get user from database: %s", err.Error()), "tag-error")
		return
	}
	if u == nil {
		log.Error().Str("user_id", userId).Msg("user not found in database")
		render.RenderHTMXCompatibleError(w, r, "User not found in database", "tag-error")
		return
	}

	tagName := r.FormValue("new-tag")
	if strings.TrimSpace(tagName) == "" {
		render.RenderHTMXCompatibleError(w, r, "Tag can not be blank", "tag-error")
		return
	}

	if len(tagName) > MaxTagNameLength {
		render.RenderHTMXCompatibleError(w, r, "Tag is too long", "tag-error")
		return
	}

	if !roleValidationRegex.MatchString(tagName) {
		render.RenderHTMXCompatibleError(w, r, "Tag is in an invalid format. May only be alphanumeric with - and _", "tag-error")
		return
	}

	if slices.Contains(u.Roles, tagName) {
		render.RenderHTMXCompatibleError(w, r, fmt.Sprintf("Tag `%s` already exists on user", tagName), "tag-error")
		return
	}

	u.Roles = append(u.Roles, tagName)
	err = e.Database.SaveUser(r.Context(), u)
	if err != nil {
		log.Error().Err(err).Str("user_id", u.Id).Strs("new_roles", u.Roles).Msg("could not update user roles")
		render.RenderHTMXCompatibleError(w, r, fmt.Sprintf("Could not update user in database: %s", err.Error()), "tag-error")
		return
	}

	render.Render(w, "tagtableinternal.gohtml", &editUserParams{
		User:         u,
		MissingRoles: e.buildMissingRoles(u),
	})

}

func (e *Env) HandleUserTagDelete(w http.ResponseWriter, r *http.Request) {
	if logged := session.GetUserFromRequest(r); logged == nil || !logged.Admin {
		render.RenderHTMXCompatibleError(w, r, "You must be logged in as admin to do this", "tag-error")
		return
	}

	tagToDelete := r.PathValue("tag")
	userId := r.PathValue("userId")

	u, err := e.Database.GetUserByGuid(r.Context(), userId)
	if err != nil {
		log.Error().Err(err).Str("user_id", userId).Msg("could not get user from database")
		render.RenderHTMXCompatibleError(w, r, fmt.Sprintf("Could not get user from database: %s", err.Error()), "tag-error")
		return
	}
	if u == nil {
		log.Error().Str("user_id", userId).Msg("user not found in database")
		render.RenderHTMXCompatibleError(w, r, "User not found in database", "tag-error")
		return
	}

	newRoles := make([]string, 0)
	for _, curr := range u.Roles {
		if curr != tagToDelete {
			newRoles = append(newRoles, curr)
		}
	}
	u.Roles = newRoles
	err = e.Database.SaveUser(r.Context(), u)
	if err != nil {
		log.Error().Err(err).Str("user_id", u.Id).Strs("new_roles", newRoles).Msg("could not update user roles")
		render.RenderHTMXCompatibleError(w, r, fmt.Sprintf("Could not update user in database: %s", err.Error()), "tag-error")
		return
	}

	render.Render(w, "tagtableinternal.gohtml", &editUserParams{
		User:         u,
		MissingRoles: e.buildMissingRoles(u),
	})
}

func (e *Env) buildMissingRoles(u *user.User) []string {
	var missingRoles []string
	for _, curr := range e.Analyzer.KnownRoles() {
		if !u.HasRole(curr) {
			missingRoles = append(missingRoles, curr)
		}
	}
	return missingRoles
}

func (e *Env) RenderUserEditPage(w http.ResponseWriter, r *http.Request) {
	logged := session.GetUserFromRequest(r)
	if logged == nil || !logged.Admin {
		http.Error(w, "you must be an admin to do this", http.StatusForbidden)
		return
	}

	userId := r.PathValue("userId")
	u, err := e.Database.GetUserByGuid(r.Context(), userId)
	if err != nil {
		log.Error().Err(err).Str("user_id", userId).Msg("could not get user info")
		http.Error(w, "could not get user info", http.StatusInternalServerError)
		return
	}
	if u == nil {
		http.Error(w, "user does not exist", http.StatusNotFound)
		return
	}
	render.Render(w, "edit_user.gohtml", editUserParams{
		User:         u,
		IsSelf:       u.Id == logged.Id,
		MissingRoles: e.buildMissingRoles(u),
	})
}

func (e *Env) HandleEditUserSubmission(w http.ResponseWriter, r *http.Request) {
	if logged := session.GetUserFromRequest(r); logged == nil || !logged.Admin {
		http.Error(w, "you must be an admin for this", http.StatusForbidden)
		return
	}

	userId := r.PathValue("userId")
	u, err := e.Database.GetUserByGuid(r.Context(), userId)
	if err != nil {
		log.Error().Err(err).Str("user_id", userId).Msg("could not get user")
		http.Error(w, "could not get user", http.StatusInternalServerError)
		return
	}
	if u == nil {
		log.Warn().Str("user_id", userId).Msg("could not find user")
		http.Error(w, "could not find user", http.StatusNotFound)
		return
	}

	newPwd := r.FormValue("new-pwd")
	if strings.TrimSpace(newPwd) != "" {
		err := u.SetPassword(newPwd, e.Configuration)
		if err != nil {
			if errors.Is(err, user.ErrInvalidPasswordChars) {
				http.Error(w, "Password contains invalid characters", http.StatusBadRequest)
				return
			}
			log.Error().Err(err).Msg("could not set user password")
			http.Error(w, "could not set user password", http.StatusInternalServerError)
			return
		}

		err = e.Database.SaveUser(r.Context(), u)
		if err != nil {
			log.Error().Err(err).Msg("could not persist changes to database")
			http.Error(w, "could not persist changes to database", http.StatusInternalServerError)
			return
		}

	}

	http.Redirect(w, r, "/admin", http.StatusFound)

}

func (e *Env) HandleAdminPage(w http.ResponseWriter, r *http.Request) {
	u := session.GetUserFromRequest(r)
	if u == nil || !u.Admin {
		http.Error(w, "you cannot access this page", http.StatusForbidden)
		return
	}

	allUsers, err := e.Database.GetAllUsers(r.Context())
	if err != nil {
		log.Error().Err(err).Msg("could not retrieve users from database")
		http.Error(w, "could not retrieve users from database", http.StatusInternalServerError)
		return
	}

	rawRules := e.Analyzer.Rules()

	allRules := make([]*rules.DisplayableRule, len(rawRules))
	for i := range rawRules {
		allRules[i] = rules.RuleToDisplayableRule(rawRules[i])
	}

	render.Render(w, "admin.gohtml", adminParams{
		Users:       allUsers,
		Rules:       allRules,
		OIDCEnabled: e.Configuration.GetBool(config.ConfigKeyOIDCEnabled),
	})
}

type createUserPageParams struct {
	Username string
	Error    string
}

func (e *Env) HandleCreateUserPage(w http.ResponseWriter, r *http.Request) {
	u := session.GetUserFromRequest(r)
	if u == nil || !u.Admin {
		http.Error(w, "you must be an admin to access this page", http.StatusUnauthorized)
		return
	}

	render.Render(w, "create_user_page.gohtml", &createUserPageParams{})
}

func (e *Env) HandleCreateUserPost(w http.ResponseWriter, r *http.Request) {
	u := session.GetUserFromRequest(r)
	if u == nil || !u.Admin {
		http.Error(w, "you must be an admin to access this page", http.StatusUnauthorized)
		return
	}

	username := r.FormValue("username")
	if username == "" {
		render.Render(w, "create_user_page.gohtml", &createUserPageParams{
			Error: "Username may not be blank",
		})
		return
	}

	pw1 := r.FormValue("pw1")
	pw2 := r.FormValue("pw2")

	if pw1 == "" {
		render.Render(w, "create_user_page.gohtml", &createUserPageParams{
			Error:    "Password may not be blank",
			Username: username,
		})
		return
	}

	if pw1 != pw2 {
		render.Render(w, "create_user_page.gohtml", &createUserPageParams{
			Error:    "Passwords do not match",
			Username: username,
		})
		return
	}

	eu, err := e.Database.GetUserByUsername(r.Context(), username)
	if err != nil {
		log.Error().Err(err).Str("username", username).Msg("could not query for existing user")
		render.Render(w, "create_user_page.gohtml", &createUserPageParams{
			Error:    "Could not query for username",
			Username: username,
		})
		return
	}

	if eu != nil {
		render.Render(w, "create_user_page.gohtml", &createUserPageParams{
			Error:    "Username already exists",
			Username: username,
		})
		return
	}

	nu := &user.User{
		Username: username,
	}
	err = nu.SetPassword(pw1, e.Configuration)
	if err != nil {
		if errors.Is(err, user.ErrInvalidPasswordChars) {
			render.Render(w, "create_user_page.gohtml", &createUserPageParams{
				Error:    "Password contains invalid characters",
				Username: username,
			})
			return
		}
		log.Error().Err(err).Msg("could not set password")
		render.Render(w, "create_user_page.gohtml", &createUserPageParams{
			Error:    "Could not hash password",
			Username: username,
		})
		return
	}

	err = e.Database.CreateUser(r.Context(), nu)
	if err != nil {
		log.Error().Err(err).Str("username", username).Msg("could not create user in database")
		render.Render(w, "create_user_page.gohtml", &createUserPageParams{
			Error:    "Could not create user in database",
			Username: username,
		})
		return
	}

	http.Redirect(w, r, "/admin", http.StatusFound)
}

func (e *Env) HandleAdminUnenrollTOTP(w http.ResponseWriter, r *http.Request) {
	u := session.GetUserFromRequest(r)
	if u == nil || !u.Admin {
		http.Error(w, "you must be an admin to access this page", http.StatusUnauthorized)
		return
	}

	userId := r.PathValue("userId")
	if u.Id == userId {
		log.Warn().Str("user_id", userId).Msg("tried to admin uneroll self")
		http.Error(w, "to unenroll yourself, you must use the normal method", http.StatusUnprocessableEntity)
		return
	}

	userToModify, err := e.Database.GetUserByGuid(r.Context(), userId)
	if err != nil {
		log.Warn().Err(err).Str("user_id", userId).Msg("could not get user from database")
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	if userToModify == nil {
		log.Warn().Str("user_id", userId).Msg("user not found")
		http.Error(w, "user not found", http.StatusNotFound)
		return
	}

	userToModify.TOTPSeed = nil
	err = e.Database.SaveUser(r.Context(), userToModify)
	if err != nil {
		log.Warn().Str("user_id", userId).Err(err).Msg("could not save user to database")
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}

	http.Redirect(w, r, fmt.Sprintf("/admin/users/%s", userId), http.StatusFound) // #nosec G710 -- we know this is a valid userID from saving
}

func (e *Env) HandleUserDelete(w http.ResponseWriter, r *http.Request) {
	u := session.GetUserFromRequest(r)
	if u == nil || !u.Admin {
		http.Error(w, "you must be an admin to access this page", http.StatusUnauthorized)
		return
	}

	userId := r.PathValue("userId")

	if u.Id == userId {
		log.Warn().Str("user_id", userId).Msg("tried to delete self")
		http.Error(w, "you cannot delete yourself", http.StatusUnprocessableEntity)
		return
	}

	err := e.Database.DeleteUser(r.Context(), userId)
	if err != nil {
		// TODO: clean this up, render error a bit nicer
		log.Warn().Str("user_id", userId).Err(err).Msg("could not delete user")
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}

	http.Redirect(w, r, "/admin", http.StatusFound)
}

func (e *Env) HandleUserDisableEnable(w http.ResponseWriter, r *http.Request) {
	u := session.GetUserFromRequest(r)
	if u == nil || !u.Admin {
		http.Error(w, "you must be an admin to access this page", http.StatusUnauthorized)
		return
	}

	userId := r.PathValue("userId")

	if u.Id == userId {
		log.Warn().Str("user_id", userId).Msg("tried to delete self")
		http.Error(w, "you cannot delete yourself", http.StatusUnprocessableEntity)
		return
	}

	shouldEnable := r.FormValue("enabled") != ""
	log.Debug().Str("user_id", userId).Bool("should_enable", shouldEnable).Msg("got enable/disable request")

	err := e.Database.SetUserEnabled(r.Context(), userId, shouldEnable)
	if err != nil {
		log.Error().Err(err).Str("user_id", userId).Bool("should_enable", shouldEnable).Msg("could not enable or disable user")
		render.RenderHTMXCompatibleError(w, r, "Could not modify user -- database error", "enable-disable-error")
		return
	}

	// dirty hack here to avoid using (and querying for) the entire user struct
	params := map[string]any{}
	params["Error"] = ""
	params["User"] = struct {
		Id       string
		Disabled bool
	}{userId, !shouldEnable}
	render.Render(w, "account_disable_switch.gohtml", params)
}

type oidcManageParams struct {
	Clients []oidcmodel.ClientSummary
}

func (e *Env) HandleOIDCManage(w http.ResponseWriter, r *http.Request) {
	u := session.GetUserFromRequest(r)
	if u == nil || !u.Admin {
		http.Error(w, "you must be an admin to access this page", http.StatusUnauthorized)
		return
	}

	if !e.Configuration.GetBool(config.ConfigKeyOIDCEnabled) {
		http.Error(w, "oidc is disabled", http.StatusConflict)
		return
	}

	allClients, err := e.Database.GetOIDCClientIDsAndNames(r.Context())
	if err != nil {
		log.Error().Err(err).Msg("could not get OIDC client summaries")
		http.Error(w, "could not query for OIDC client summaries", http.StatusInternalServerError)
		return
	}

	render.Render(w, "oidc_manage.gohtml", oidcManageParams{Clients: allClients})
}

type oidcClientCreateParams struct {
	Error       string
	ClientName  string
	RedirectURI string
}

func (e *Env) HandleOIDCClientCreateGet(w http.ResponseWriter, r *http.Request) {
	u := session.GetUserFromRequest(r)
	if u == nil || !u.Admin {
		http.Error(w, "you must be an admin to access this page", http.StatusUnauthorized)
		return
	}

	if !e.Configuration.GetBool(config.ConfigKeyOIDCEnabled) {
		http.Error(w, "oidc is disabled", http.StatusConflict)
		return
	}

	render.Render(w, "oidc_client_create.gohtml", oidcClientCreateParams{})
}

type oidcClientCreateSuccess struct {
	ClientID     string
	ClientSecret string
}

func (e *Env) HandleOIDCClientCreatePost(w http.ResponseWriter, r *http.Request) {
	u := session.GetUserFromRequest(r)
	if u == nil || !u.Admin {
		http.Error(w, "you must be an admin to access this page", http.StatusUnauthorized)
		return
	}

	if !e.Configuration.GetBool(config.ConfigKeyOIDCEnabled) {
		http.Error(w, "oidc is disabled", http.StatusConflict)
		return
	}

	err := r.ParseForm()
	if err != nil {
		log.Error().Err(err).Msg("could not parse OIDC Client create form")
		http.Error(w, "could not parse OIDC client create form", http.StatusBadRequest)
		return
	}

	clientName := strings.TrimSpace(r.FormValue("client-name"))
	redirectURL := strings.TrimSpace(r.FormValue("redirect-uri"))

	if clientName == "" {
		render.Render(w, "oidc_client_create.gohtml", oidcClientCreateParams{
			Error:       "Client Name can not be empty",
			RedirectURI: redirectURL,
			ClientName:  clientName,
		})
		return
	}

	err = oidcmodel.ValidateURI(redirectURL)
	if err != nil {
		render.Render(w, "oidc_client_create.gohtml", oidcClientCreateParams{
			Error:       err.Error(),
			RedirectURI: redirectURL,
			ClientName:  clientName,
		})
		return
	}

	client, secret, err := oidcmodel.NewOIDCClient(clientName, redirectURL)
	if err != nil {
		log.Error().Err(err).Msg("could not create client structure")
		render.Render(w, "oidc_client_create.gohtml", oidcClientCreateParams{
			Error:       fmt.Sprintf("error creating client structure: %s", err.Error()),
			RedirectURI: redirectURL,
			ClientName:  clientName,
		})
		return
	}

	err = e.Database.CreateOIDCClient(r.Context(), client)
	if err != nil {
		log.Error().Err(err).Msg("could not store client in database")
		if errors.Is(err, sqlite3.ErrConstraintUnique) {
			render.Render(w, "oidc_client_create.gohtml", oidcClientCreateParams{
				Error:       fmt.Sprintf("Client name %s is already in use", clientName),
				RedirectURI: redirectURL,
				ClientName:  clientName,
			})
		} else {
			render.Render(w, "oidc_client_create.gohtml", oidcClientCreateParams{
				Error:       fmt.Sprintf("error put client in database: %s", err.Error()),
				RedirectURI: redirectURL,
				ClientName:  clientName,
			})
		}
		return
	}

	render.Render(w, "oidc_client_create_success.gohtml", oidcClientCreateSuccess{
		ClientID:     client.ID,
		ClientSecret: secret,
	})

}
