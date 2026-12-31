package services

// dockerGone meldet dockerGoneScript, wenn Docker auf Dauer weg ist.
const dockerGone = "gone"

// dockerGoneScript prüft ohne root, ob Docker auf Dauer weg ist: kein Dienst
// (nur der Client) oder ein abgeschalteter, der nicht läuft. Jede andere Lage
// bleibt ohne Meldung, dann behält LCM den Bestand - so bei Podman, nerdctl,
// Snap, Synology und unbekanntem Init-System. root stellt Tests ein eigenes
// Dateisystem vor die Pfade.
func dockerGoneScript(root string) string {
	return `R=` + shellQuote(root) + `
PATH=$PATH:/usr/local/sbin:/usr/sbin:/sbin
docker --version 2>/dev/null | grep -q '^Docker version' || exit 0
case $(command -v docker) in */snap/*) exit 0 ;; esac
for other in /snap/bin/docker /run/podman/podman.sock /var/packages; do
  [ -e "$R$other" ] && exit 0
done
grep -qsx dockerd "$R"/proc/[0-9]*/comm && exit 0
daemon=$(command -v dockerd)

if [ -d "$R/run/systemd/system" ]; then
  unit() { systemctl show -p "$1" "$2" 2>/dev/null; }
  off() {
    [ "$(unit ActiveState "$1")" = ActiveState=inactive ] || return 1
    case $(unit LoadState "$1") in LoadState=not-found | LoadState=masked) return 0 ;; esac
    case $(unit UnitFileState "$1") in
      UnitFileState=disabled) return 0 ;;
      UnitFileState=generated) [ -z "$daemon" ] ;;
      *) return 1 ;;
    esac
  }
  off docker.service && off docker.socket || exit 0
  # Ein von Hand gestarteter Daemon ohne Unit gilt nicht als entfernt.
  [ -n "$daemon" ] && [ "$(unit LoadState docker.service)" = LoadState=not-found ] && exit 0
elif [ -d "$R/run/openrc" ]; then
  [ -e "$R/run/openrc/started/docker" ] && exit 0
  for link in "$R"/etc/runlevels/*/docker; do
    [ -e "$link" ] && exit 0
  done
  [ -n "$daemon" ] && [ ! -e "$R/etc/init.d/docker" ] && exit 0
else
  exit 0
fi
echo ` + dockerGone
}

var dockerGoneCmd = "sh -c " + shellQuote(dockerGoneScript(""))
