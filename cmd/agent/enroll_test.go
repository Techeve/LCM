package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestReadToken: Das Token ist der dauerhafte Zugang des Agents. Als Argument
// steht es in der Prozessliste - das geht weiter, aber mit Hinweis.
func TestReadToken(t *testing.T) {
	const token = "lcma1.abc"
	file := func(content string, mode os.FileMode) string {
		path := filepath.Join(t.TempDir(), "token")
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	hidden := func() (string, error) { return " " + token + "\r", nil }
	for _, tc := range []struct {
		name   string
		args   []string
		in     tokenInput
		want   string // leer: Fehler erwartet
		warned bool
	}{
		{"Pipe", []string{"-"}, tokenInput{stdin: strings.NewReader(token + "\nrest\n")}, token, false},
		{"Pipe ohne Zeilenende", []string{"-"}, tokenInput{stdin: strings.NewReader("  " + token)}, token, false},
		{"Pipe leer", []string{"-"}, tokenInput{stdin: strings.NewReader("\n" + token)}, "", false},
		{"Terminal", []string{"-"}, tokenInput{prompt: hidden}, token, false},
		{"Terminal abgebrochen", []string{"-"}, tokenInput{prompt: func() (string, error) { return "", errors.New("weg") }}, "", false},
		{"Datei", []string{"--token-file", file(token+"\n", 0o600)}, tokenInput{}, token, false},
		{"Datei für alle lesbar", []string{"--token-file", file(token, 0o644)}, tokenInput{}, token, true},
		{"Datei fehlt", []string{"--token-file", "/nicht/da"}, tokenInput{}, "", false},
		{"Datei ohne Namen", []string{"--token-file"}, tokenInput{}, "", false},
		{"Argument", []string{token}, tokenInput{}, token, true},
		{"zu viele Argumente", []string{token, "x"}, tokenInput{}, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var warn bytes.Buffer
			tc.in.warn = &warn
			got, err := readToken(tc.args, tc.in)
			if got != tc.want || (err == nil) != (tc.want != "") {
				t.Errorf("%q, %v; erwartet %q", got, err, tc.want)
			}
			if (warn.Len() > 0) != tc.warned {
				t.Errorf("Hinweis: %q", warn.String())
			}
			if strings.Contains(warn.String(), "abc") || (err != nil && strings.Contains(err.Error(), "abc")) {
				t.Errorf("Ausgabe nennt das Token: %q, %v", warn.String(), err)
			}
		})
	}
}

// TestReadTokenBegrenztDieEingabe: Eine versehentlich angegebene große Datei liest
// enroll nicht ganz ein.
func TestReadTokenBegrenztDieEingabe(t *testing.T) {
	got, err := readToken([]string{"-"}, tokenInput{stdin: strings.NewReader(strings.Repeat("x", 1<<20))})
	if err != nil || len(got) != maxTokenBytes {
		t.Errorf("%d Zeichen, %v", len(got), err)
	}
}

// Der Schalter für die Anmeldung ohne TLS darf überall stehen und gehört nicht
// zu den Argumenten des Tokens.
func TestCutAllowHTTP(t *testing.T) {
	for _, tc := range []struct {
		args, rest []string
		allow      bool
	}{
		{[]string{"http://lcm.lan", "-"}, []string{"http://lcm.lan", "-"}, false},
		{[]string{"http://lcm.lan", "-", "--allow-http"}, []string{"http://lcm.lan", "-"}, true},
		{[]string{"--allow-http", "http://lcm.lan", "--token-file", "f"}, []string{"http://lcm.lan", "--token-file", "f"}, true},
	} {
		rest, allow := cutAllowHTTP(tc.args)
		if !slices.Equal(rest, tc.rest) || allow != tc.allow {
			t.Errorf("cutAllowHTTP(%v) = %v, %v", tc.args, rest, allow)
		}
	}
}
