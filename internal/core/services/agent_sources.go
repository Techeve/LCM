package services

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"LCM/internal/core/agentcaps"
	"LCM/internal/core/domain"
)

// Der Agent kommt nur aus der Techeve-Quelle.
//
// apt, dnf, zypper und apk nehmen lcm-agent aus jeder eingetragenen Quelle, die
// ihn führt. LCM zählt deshalb nur Versionen aus der Techeve-Quelle oder einem
// freigegebenen Spiegel und bindet die Installation daran: dnf schaltet fremde
// Quellen mit lcm-agent für den Aufruf ab, zypper nimmt --from. apt und apk
// können das nicht, dort bricht der Lauf ab, sobald eine fremde Quelle dieselbe
// Version führt. pacman installiert ohnehin nur aus dem Repo techeve.
//
// Lässt sich die Herkunft nicht feststellen, gilt die Version wie bisher, und
// der Job vermerkt es.

// techevePackageHost ist der Host der Paketquelle von Techeve, alle Kanäle.
const techevePackageHost = "repo.techeve.de"

// Marken der Quellen-Adressen in der Ausgabe der Versionsskripte.
const (
	// agentMarkRepo: „<Marke>\t<Kennung>\t<Adresse>“ (dnf).
	agentMarkRepo = "LCM_AGENT_REPO"
	// agentMarkZyppRepo steht vor jeder Zeile von `zypper lr -u`.
	agentMarkZyppRepo = "LCM_AGENT_ZYPPER_REPO"
)

// agentRepoURLsDnf liest die Adressen der Paketquellen aus den Repo-Dateien:
// dnf nennt bei einer Version nur die Kennung der Quelle. Weitere Adressen
// stehen in eingerückten Folgezeilen.
const agentRepoURLsDnf = `awk 'FNR==1{id="";key=""} /^[[:space:]]*\[/{id=$0; gsub(/^[[:space:]]*\[|\][[:space:]]*$/,"",id); key=""; next} ` +
	`/^[[:space:]]*[#;]/{next} /^[^[:space:]=]+[[:space:]]*=/{key=$0; sub(/[[:space:]]*=.*/,"",key); sub(/^[^=]*=/,"")} ` +
	`id!="" && (key=="baseurl"||key=="metalink"||key=="mirrorlist"){n=split($0,u,/[[:space:],]+/); ` +
	`for(i=1;i<=n;i++) if(u[i]!="") printf "` + agentMarkRepo + `\t%s\t%s\n",id,u[i]}' /etc/dnf/dnf.conf /etc/yum.repos.d/*.repo 2>/dev/null`

// agentRepoURLsCommand liefert das Kommando, das die Adressen der Quellen nennt;
// "" = apt, apk und pacman nennen sie schon in der Versionsliste.
func agentRepoURLsCommand(family string) string {
	switch family {
	case pkgDnf:
		return agentRepoURLsDnf
	case pkgZypper:
		return `ZYPP_LOCK_TIMEOUT=` + agentZyppLockWait + ` zypper -n lr -u 2>/dev/null | sed 's/^/` + agentMarkZyppRepo + ` /'`
	}
	return ""
}

// addRepoLine merkt sich die Adresse aus einer Zeile mit Marke.
func (v *agentVersions) addRepoLine(line string) {
	if rest, ok := strings.CutPrefix(line, agentMarkRepo+"\t"); ok {
		if id, address, ok := strings.Cut(rest, "\t"); ok {
			v.RepoURLs[id] = append(v.RepoURLs[id], address)
		}
		return
	}
	// `# | Alias | Name | … | URI`: Die Versionsliste nennt den Namen oder Alias.
	f := strings.Split(strings.TrimPrefix(line, agentMarkZyppRepo), "|")
	if len(f) < 7 {
		return
	}
	address := strings.TrimSpace(f[len(f)-1])
	for _, key := range []string{strings.TrimSpace(f[1]), strings.TrimSpace(f[2])} {
		if !slices.Contains(v.RepoURLs[key], address) {
			v.RepoURLs[key] = append(v.RepoURLs[key], address)
		}
	}
}

// AgentSourceHosts nennt, wem LCM beim Paket lcm-agent außer der Techeve-Quelle
// traut.
type AgentSourceHosts struct {
	// Mirrors sind die freigegebenen eigenen Spiegel (Einstellungen).
	Mirrors []string
	// Caches sind host:port der APT-Caches. Bei ihnen steht das eigentliche
	// Ziel im Pfad: http://cache:3142/HTTPS///repo.techeve.de/…
	Caches []string
}

// agentOrigin bewertet eine Quelle. Die Reihenfolge zählt: Der höhere Wert
// gewinnt, wenn eine Quelle mehrere Adressen hat.
type agentOrigin int

const (
	originTrusted agentOrigin = iota
	originUnknown
	originForeign
)

func (h AgentSourceHosts) trusts(host string) bool {
	host = strings.ToLower(host)
	return host == techevePackageHost || slices.Contains(h.Mirrors, host)
}

// judgeURL bewertet eine Adresse. Alles ohne http(s) (lokale Dateien, CD) ist
// fremd.
func (h AgentSourceHosts) judgeURL(address string) agentOrigin {
	u, err := url.Parse(address)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return originForeign
	}
	// Eine Variable im Hostnamen löst erst der Server auf.
	if strings.Contains(u.Hostname(), "$") {
		return originUnknown
	}
	if h.trusts(u.Hostname()) {
		return originTrusted
	}
	// http://HTTPS///repo.techeve.de/… versteht nur apt-cacher-ng als Proxy.
	viaProxy := strings.EqualFold(u.Host, "HTTPS")
	if viaProxy || slices.ContainsFunc(h.Caches, func(c string) bool { return strings.EqualFold(c, u.Host) }) {
		target := strings.TrimPrefix(strings.TrimLeft(u.Path, "/"), "HTTPS///")
		host, _, _ := strings.Cut(target, "/")
		if h.trusts(host) {
			return originTrusted
		}
	}
	return originForeign
}

func (h AgentSourceHosts) judge(addresses []string) agentOrigin {
	if len(addresses) == 0 {
		return originUnknown
	}
	worst := originTrusted
	for _, a := range addresses {
		worst = max(worst, h.judgeURL(a))
	}
	return worst
}

// originAddresses sind die Adressen einer Quelle, wie die Paketverwaltung sie in
// der Versionsliste nennt: apt „<Adresse> Suite/Komponente …“, apk „[@Tag]
// <Adresse>“, dnf und zypper Kennung bzw. Name.
func (v agentVersions) originAddresses(family, origin string) []string {
	if family == pkgDnf || family == pkgZypper {
		return v.RepoURLs[origin]
	}
	f := strings.Fields(origin)
	if len(f) == 0 {
		return nil
	}
	address := f[0]
	if family == pkgApk {
		address = f[len(f)-1]
	}
	if !strings.HasPrefix(address, "/") && !strings.Contains(address, ":") {
		return nil
	}
	return []string{address}
}

// originLabel nennt eine Quelle für Protokoll und Meldung, ohne Zugangsdaten.
func (v agentVersions) originLabel(family, origin string) string {
	if family == pkgDnf || family == pkgZypper {
		var addresses []string
		for _, a := range v.RepoURLs[origin] {
			addresses = append(addresses, domain.WithoutUserinfo(a))
		}
		if len(addresses) > 0 {
			return origin + " " + strings.Join(addresses, " ")
		}
		return origin
	}
	f := strings.Fields(origin)
	for i := range f {
		if strings.Contains(f[i], "://") {
			f[i] = domain.WithoutUserinfo(f[i])
		}
	}
	return strings.Join(f, " ")
}

// sourceText nennt die Quellen einer Version für das Protokoll.
func (v agentVersions) sourceText(ver string) string {
	var labels []string
	for _, origin := range v.Origins[ver] {
		labels = append(labels, v.originLabel(v.Family, origin))
	}
	return strings.Join(labels, ", ")
}

// judgeAgentSources teilt die Versionen nach Herkunft: Available behält, was
// mindestens eine nicht fremde Quelle führt.
func judgeAgentSources(mgr string, v agentVersions, hosts AgentSourceHosts) agentVersions {
	v.Family = pkgFamily(mgr)
	v.Listed = v.Available
	v.Foreign, v.Allowed = map[string][]string{}, map[string][]string{}
	if v.Family == pkgPacman {
		return v
	}
	v.Available = nil
	for _, ver := range v.Listed {
		for _, origin := range v.Origins[ver] {
			verdict := hosts.judge(v.originAddresses(v.Family, origin))
			v.UnknownSource = v.UnknownSource || verdict == originUnknown
			if verdict != originForeign {
				v.Allowed[ver] = append(v.Allowed[ver], origin)
				continue
			}
			v.Foreign[ver] = append(v.Foreign[ver], v.originLabel(v.Family, origin))
			if !slices.Contains(v.ForeignRepos, origin) {
				v.ForeignRepos = append(v.ForeignRepos, origin)
			}
		}
		if len(v.Allowed[ver]) > 0 {
			v.Available = append(v.Available, ver)
		}
	}
	return v
}

// takesForeign meldet, ob die Paketverwaltung diese Version von einer fremden
// Quelle nehmen könnte und sich das nicht verhindern lässt.
func (v agentVersions) takesForeign(ver string) bool {
	return (v.Family == pkgApt || v.Family == pkgApk) && len(v.Foreign[ver]) > 0
}

// planAgentFromSources wählt nur unter erlaubten Quellen. Käme die gesuchte
// Version von einer fremden, gibt es kein Update, und der Plan nennt sie.
func planAgentFromSources(v agentVersions, limit string) AgentUpdatePlan {
	plan := planAgentUpdate(v, limit)
	all := v
	all.Available = v.Listed
	wanted := planAgentUpdate(all, limit)
	blocked := ""
	switch update := string(agentcaps.ActionUpdate); {
	case plan.Action == update && v.takesForeign(plan.Target):
		blocked = plan.Target
	case plan.Action != update && wanted.Action == update:
		blocked = wanted.Target
	}
	if blocked == "" {
		return plan
	}
	plan.Action, plan.Reason, plan.Target = string(agentcaps.ActionNone), agentReasonForeignSource, ""
	plan.ForeignSources, plan.blockedVersion = v.Foreign[blocked], blocked
	return plan
}

func foreignSourceMessage(plan AgentUpdatePlan) string {
	return fmt.Sprintf("lcm-agent %s käme aus einer fremden Paketquelle (%s), deshalb wurde nichts installiert. "+
		"Entferne die Quelle am Server oder trage sie, wenn du ihr traust, unter Einstellungen → Allgemein bei den Agent-Quellen ein",
		plan.blockedVersion, strings.Join(plan.ForeignSources, ", "))
}

// reDnfRepoID: Nur solche Kennungen gehen in die Befehlszeile.
var reDnfRepoID = regexp.MustCompile(`^[A-Za-z0-9_.:][A-Za-z0-9_.:-]*$`)

// agentBinding sind die Schalter, die die Installation an die erlaubten Quellen
// binden.
func agentBinding(v agentVersions, ver string) ([]string, error) {
	var args []string
	switch v.Family {
	case pkgDnf:
		// Nur die fremden Quellen mit lcm-agent fallen weg, Abhängigkeiten
		// kommen weiter aus allen übrigen.
		for _, id := range v.ForeignRepos {
			if !reDnfRepoID.MatchString(id) {
				return nil, fmt.Errorf("die fremde paketquelle %q lässt sich nicht ausschließen, deshalb wurde nichts installiert", id)
			}
			args = append(args, "--disablerepo="+shellQuote(id))
		}
	case pkgZypper:
		for _, name := range v.Allowed[ver] {
			args = append(args, "--from "+shellQuote(name))
		}
	}
	return args, nil
}

// agentInstallFrom baut die Installation von ver aus einer erlaubten Quelle.
func agentInstallFrom(mgr string, v agentVersions, ver string) (string, error) {
	if v.takesForeign(ver) {
		return "", fmt.Errorf("lcm-agent %s liegt auch in einer fremden Paketquelle (%s)", ver, strings.Join(v.Foreign[ver], ", "))
	}
	bind, err := agentBinding(v, ver)
	if err != nil {
		return "", err
	}
	return agentInstallScriptFor(mgr, ver, bind...)
}
