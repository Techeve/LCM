package main

// lockDataDir: Unter Windows (nur Entwicklungsbauten) gibt es keine Sperre;
// einen laufenden Dienst erkennt die Rotation an der Steuerbuchse.
func lockDataDir(string, bool) (release func(), err error) {
	return func() {}, nil
}
