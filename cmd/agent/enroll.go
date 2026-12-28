package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"

	"golang.org/x/term"

	"LCM/internal/agent"
	"LCM/internal/i18n"
	"LCM/internal/version"
)

// Das Token aus LCM ist der dauerhafte Zugang des Agents. Auf der
// Befehlszeile stünde es in der Prozessliste, im sudo-Protokoll und im
// Verlauf der Shell; deshalb liest enroll es von stdin oder aus einer Datei.

// maxTokenBytes begrenzt, was enroll als Token liest.
const maxTokenBytes = 4 << 10

// tokenInput ist, woher enroll das Token liest.
type tokenInput struct {
	stdin io.Reader
	// prompt fragt verdeckt am Terminal; nil, wenn stdin keines ist.
	prompt func() (string, error)
	warn   io.Writer
}

func terminalInput() tokenInput {
	in := tokenInput{stdin: os.Stdin, warn: os.Stderr}
	if fd := int(os.Stdin.Fd()); term.IsTerminal(fd) {
		in.prompt = func() (string, error) {
			fmt.Fprint(os.Stderr, i18n.T("Token from LCM (input is hidden): ", "Token aus LCM (Eingabe bleibt unsichtbar): "))
			raw, err := term.ReadPassword(fd)
			fmt.Fprintln(os.Stderr)
			return string(raw), err
		}
	}
	return in
}

// allowHTTPFlag erlaubt die Anmeldung ohne TLS an einem anderen Rechner.
const allowHTTPFlag = "--allow-http"

// enrollCommand: lcm-agent enroll <url> (- | --token-file <datei> | <token>) [--allow-http].
func enrollCommand(args []string, log *slog.Logger) error {
	args, allowHTTP := cutAllowHTTP(args)
	if len(args) < 2 {
		return enrollUsage()
	}
	token, err := readToken(args[1:], terminalInput())
	if err != nil {
		return err
	}
	return agent.Enroll(args[0], token, version.String(), allowHTTP, log)
}

// cutAllowHTTP nimmt den Schalter aus den Argumenten.
func cutAllowHTTP(args []string) (rest []string, allow bool) {
	rest = slices.DeleteFunc(slices.Clone(args), func(a string) bool { return a == allowHTTPFlag })
	return rest, len(rest) < len(args)
}

func enrollUsage() error {
	return errors.New(i18n.T("usage: lcm-agent enroll <lcm-server-url> - | --token-file <file> | <token>",
		"verwendung: lcm-agent enroll <lcm-server-url> - | --token-file <datei> | <token>"))
}

// readToken liest das Token aus stdin, einer Datei oder dem Argument.
func readToken(args []string, in tokenInput) (string, error) {
	switch {
	case len(args) == 1 && args[0] == "-":
		if in.prompt != nil {
			return cleanToken(in.prompt())
		}
		return firstLine(in.stdin)
	case len(args) == 2 && args[0] == "--token-file":
		return readTokenFile(args[1], in.warn)
	case len(args) == 1 && !strings.HasPrefix(args[0], "-"):
		// Geht weiter wie bisher: Skripte rufen enroll so auf.
		fmt.Fprintln(in.warn, i18n.T("Note: on the command line the token is visible in the process list, the sudo log and the shell history. Better: lcm-agent enroll <url> -",
			"Hinweis: Auf der Befehlszeile steht das Token in der Prozessliste, im sudo-Protokoll und im Verlauf der Shell. Besser: lcm-agent enroll <url> -"))
		return args[0], nil
	}
	return "", enrollUsage()
}

func readTokenFile(path string, warn io.Writer) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	if info, err := f.Stat(); err == nil && info.Mode().Perm()&0o077 != 0 {
		fmt.Fprintln(warn, i18n.Tf("Note: %s can be read by other users.", "Hinweis: %s ist für andere Benutzer lesbar.", path))
	}
	return firstLine(f)
}

// firstLine liest die erste Zeile, höchstens maxTokenBytes.
func firstLine(r io.Reader) (string, error) {
	line, err := bufio.NewReader(io.LimitReader(r, maxTokenBytes)).ReadString('\n')
	if errors.Is(err, io.EOF) {
		err = nil // letzte Zeile ohne Zeilenende
	}
	return cleanToken(line, err)
}

func cleanToken(token string, err error) (string, error) {
	if err != nil {
		return "", fmt.Errorf(i18n.T("reading the token: %w", "token lesen: %w"), err)
	}
	if token = strings.TrimSpace(token); token == "" {
		return "", errors.New(i18n.T("no token given", "kein Token angegeben"))
	}
	return token, nil
}
