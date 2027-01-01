package services

import (
	"fmt"
	"strconv"
	"strings"
)

// selinuxPortsScript schreibt „enforcing", wenn SELinux durchgreift, und dazu die
// Port-Freigaben. Ohne semanage oder ohne root fehlen die Freigaben.
const selinuxPortsScript = `[ "$(cat /sys/fs/selinux/enforce 2>/dev/null)" = 1 ] || exit 0; ` +
	`echo enforcing; semanage port -l 2>/dev/null || true`

// explainSELinux ergänzt cause, wenn SELinux sshd den neuen Port verwehrt. sshd
// lädt die Konfiguration dann ohne Fehler, lauscht dort aber nicht, und der
// Grund steht nur im Journal des Servers. Freigeben muss ihn der Betreiber.
func (c *sshPortChange) explainSELinux(cause error) error {
	port := c.plan.newPort
	if up, err := listensOn(c.conn, c.server, port); err != nil || up {
		return cause
	}
	out, _, err := c.conn.Run(privRun(c.server, selinuxPortsScript))
	if err != nil {
		return cause
	}
	enforcing, known, allowed := parseSELinuxPorts(out, port)
	if !enforcing || allowed {
		return cause
	}
	reason := "SELinux gibt sshd diesen Port nicht frei"
	if !known {
		reason = "Wahrscheinlich gibt SELinux sshd diesen Port nicht frei"
	}
	return fmt.Errorf("%w. %s. Führe am Server als root `semanage port -a -t ssh_port_t -p tcp %d` aus "+
		"(Paket policycoreutils-python-utils) und stelle dann erneut um", cause, reason, port)
}

// parseSELinuxPorts liest die Ausgabe von selinuxPortsScript. known: Die
// Freigaben für sshd sind lesbar, allowed: port ist dabei.
func parseSELinuxPorts(out string, port int) (enforcing, known, allowed bool) {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(strings.ReplaceAll(line, ",", " "))
		switch {
		case len(fields) == 1 && fields[0] == "enforcing":
			enforcing = true
		case len(fields) > 2 && fields[0] == "ssh_port_t" && fields[1] == "tcp":
			known = true
			for _, r := range fields[2:] {
				allowed = allowed || inPortRange(r, port)
			}
		}
	}
	return enforcing, known, allowed
}

// inPortRange: port ist die Zahl r oder liegt im Bereich r („6000-6020").
func inPortRange(r string, port int) bool {
	from, to, isRange := strings.Cut(r, "-")
	if !isRange {
		to = from
	}
	low, errLow := strconv.Atoi(from)
	high, errHigh := strconv.Atoi(to)
	return errLow == nil && errHigh == nil && low <= port && port <= high
}
