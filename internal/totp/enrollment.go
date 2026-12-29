package totp

import (
	"time"
)

var enrollmentKind = []byte{'e'}

type EnrollmentTicket struct {
	UserID     string    `json:"u"`
	Seed       string    `json:"s"`
	Expiration time.Time `json:"e"`
}

func GenerateEnrollmentTicket(userID string, seed string) EnrollmentTicket {
	return EnrollmentTicket{
		UserID:     userID,
		Seed:       seed,
		Expiration: time.Now().In(time.UTC).Add(5 * time.Minute),
	}
}
