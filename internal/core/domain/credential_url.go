package domain

import (
	"encoding/json"
	"net/url"
	"strings"
)

// CredentialURL ist eine Adresse, die Benutzer und Passwort enthalten kann. In
// JSON steht sie ohne beides; gespeichert und verglichen wird der ganze Wert.
type CredentialURL string

func (u CredentialURL) MarshalJSON() ([]byte, error) {
	return json.Marshal(WithoutUserinfo(string(u)))
}

// WithoutUserinfo nimmt Benutzer und Passwort aus einer Adresse. Was sich nicht
// als Adresse lesen lässt, verliert alles bis zum letzten @.
func WithoutUserinfo(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		if u.User == nil {
			return raw
		}
		u.User = nil
		return u.String()
	}
	scheme, rest, found := strings.Cut(raw, "://")
	if !found {
		return raw[strings.LastIndex(raw, "@")+1:]
	}
	return scheme + "://" + rest[strings.LastIndex(rest, "@")+1:]
}
