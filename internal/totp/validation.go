package totp

import (
	"time"
)

var loginKind = []byte{'l'}

type LoginTicket struct {
	UserID      string    `json:"u"`
	RedirectURI string    `json:"r"`
	Expiration  time.Time `json:"e"`
}

func GenerateLoginTicket(userID, redirectURI string) LoginTicket {
	return LoginTicket{
		UserID:      userID,
		RedirectURI: redirectURI,
		Expiration:  time.Now().In(time.UTC).Add(5 * time.Minute),
	}
}
