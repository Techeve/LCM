package services

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// Ein laufender Standalone-Container mit Port, Volume, zweitem Netz und einem
// anonymen Volume aus dem Image - so, wie `docker inspect` ihn ausgibt.
const inspectStandalone = `[{"Id":"bbb222ccc333ddd444eee555fff666aaa111bbb222ccc333ddd444eee555fff6","Name":"/cache",
"Config":{"Image":"redis:7","Env":["REDIS_PASSWORD=x"],"Cmd":["redis-server"],"Volumes":{"/data":{}}},
"HostConfig":{"Binds":["/srv/cache:/etc/redis:ro"],"RestartPolicy":{"Name":"unless-stopped"},
  "PortBindings":{"6379/tcp":[{"HostIp":"127.0.0.1","HostPort":"6379"}]},"NetworkMode":"proxy"},
"Mounts":[{"Type":"bind","Source":"/srv/cache","Destination":"/etc/redis","RW":false},
  {"Type":"volume","Name":"cache-anon-vol","Destination":"/data","RW":true}],
"NetworkSettings":{"Networks":{"proxy":{"Aliases":["cache","bbb222ccc333"]},"bridge":{"Aliases":null}}}}]`

// recreateBody übernimmt die Konfiguration, setzt das neue Image und
// ergänzt das anonyme Volume, das nicht schon über Binds steht.
func TestRecreateBodyKeepsConfigOnNewImage(t *testing.T) {
	raw, err := recreateBody(inspectStandalone, "redis:7")
	if err != nil {
		t.Fatalf("recreateBody: %v", err)
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	var image string
	_ = json.Unmarshal(body["Image"], &image)
	if image != "redis:7" {
		t.Errorf("Image = %q, erwartet redis:7", image)
	}
	// Die Engine-API erwartet die Config-Felder auf oberster Ebene.
	var cfg struct {
		Env []string `json:"Env"`
		Cmd []string `json:"Cmd"`
	}
	_ = json.Unmarshal(raw, &cfg)
	if len(cfg.Env) != 1 || cfg.Env[0] != "REDIS_PASSWORD=x" || len(cfg.Cmd) != 1 {
		t.Errorf("Config nicht übernommen: %+v", cfg)
	}
	var hc struct {
		Binds         []string `json:"Binds"`
		RestartPolicy struct {
			Name string `json:"Name"`
		} `json:"RestartPolicy"`
		PortBindings map[string][]struct {
			HostPort string `json:"HostPort"`
		} `json:"PortBindings"`
		Mounts []struct {
			Type, Source, Target string
			ReadOnly             bool
		} `json:"Mounts"`
	}
	_ = json.Unmarshal(body["HostConfig"], &hc)
	if hc.RestartPolicy.Name != "unless-stopped" || hc.PortBindings["6379/tcp"][0].HostPort != "6379" {
		t.Errorf("HostConfig (Restart/Ports) nicht übernommen: %+v", hc)
	}
	if len(hc.Binds) != 1 {
		t.Errorf("Binds müssen erhalten bleiben: %v", hc.Binds)
	}
	// Das Bind-Volume /etc/redis steht schon in Binds und darf nicht doppelt
	// kommen; das anonyme /data mit seinem vorhandenen Namen schon.
	if len(hc.Mounts) != 1 || hc.Mounts[0].Source != "cache-anon-vol" || hc.Mounts[0].Target != "/data" {
		t.Errorf("anonymes volume fehlt oder doppelt: %+v", hc.Mounts)
	}
	// Netz: Aliase ohne die alte Kurz-ID; das Standardnetz bleibt ohne Alias.
	var nc struct {
		EndpointsConfig map[string]struct {
			Aliases []string `json:"Aliases"`
		} `json:"EndpointsConfig"`
	}
	_ = json.Unmarshal(body["NetworkingConfig"], &nc)
	if got := nc.EndpointsConfig["proxy"].Aliases; len(got) != 1 || got[0] != "cache" {
		t.Errorf("aliase des netzes falsch: %v", got)
	}
	if _, ok := nc.EndpointsConfig["bridge"]; !ok {
		t.Errorf("zweites netz fehlt: %+v", nc.EndpointsConfig)
	}
}

// Was in HostConfig.Mounts steht (--mount), geht unverändert in die neue
// Anfrage. Nur ein Volume ohne Namen bekommt den vorhandenen, und ergänzt wird
// nur, was weder in Binds noch in Mounts steht.
func TestRecreateBodyKeepsMounts(t *testing.T) {
	cases := map[string]struct {
		binds, mounts, inspected, want string
	}{
		"bind und tmpfs neben einem volume": {
			mounts: `[{"Type":"bind","Source":"/srv/app","Target":"/app","ReadOnly":true,"BindOptions":{"Propagation":"rprivate"}},
				{"Type":"tmpfs","Target":"/run/cache","TmpfsOptions":{"SizeBytes":1048576}}]`,
			inspected: `[{"Type":"bind","Destination":"/app"},{"Type":"tmpfs","Destination":"/run/cache"},
				{"Type":"volume","Name":"anon-image-vol","Destination":"/data","RW":true}]`,
			want: `[{"Type":"bind","Source":"/srv/app","Target":"/app","ReadOnly":true,"BindOptions":{"Propagation":"rprivate"}},
				{"Type":"tmpfs","Target":"/run/cache","TmpfsOptions":{"SizeBytes":1048576}},
				{"Type":"volume","Source":"anon-image-vol","Target":"/data","ReadOnly":false}]`,
		},
		"volume ohne namen behält das vorhandene": {
			mounts:    `[{"Type":"volume","Target":"/data/","VolumeOptions":{"NoCopy":true,"Labels":{"x":"y"}}}]`,
			inspected: `[{"Type":"volume","Name":"anon-mount-vol","Destination":"/data","RW":true}]`,
			want:      `[{"Type":"volume","Source":"anon-mount-vol","Target":"/data/","VolumeOptions":{"NoCopy":true,"Labels":{"x":"y"}}}]`,
		},
		"benanntes volume mit optionen": {
			mounts:    `[{"Type":"volume","Source":"named","Target":"/data","VolumeOptions":{"Subpath":"sub"}}]`,
			inspected: `[{"Type":"volume","Name":"named","Destination":"/data","RW":true}]`,
			want:      `[{"Type":"volume","Source":"named","Target":"/data","VolumeOptions":{"Subpath":"sub"}}]`,
		},
		"ziel in binds mit schrägstrich und optionen": {
			binds:     `["named:/data/:ro,z"]`,
			inspected: `[{"Type":"volume","Name":"named","Destination":"/data"}]`,
		},
		"volume aus volumes-from": {
			inspected: `[{"Type":"volume","Name":"shared-vol","Destination":"/shared","RW":true}]`,
			want:      `[{"Type":"volume","Source":"shared-vol","Target":"/shared","ReadOnly":false}]`,
		},
		"ziel als tmpfs belegt": {
			inspected: `[{"Type":"volume","Name":"hidden","Destination":"/tmp/x","RW":true}]`,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			hostConfig := []string{`"VolumesFrom":["data"]`, `"Tmpfs":{"/tmp/x/":""}`}
			if tc.binds != "" {
				hostConfig = append(hostConfig, `"Binds":`+tc.binds)
			}
			if tc.mounts != "" {
				hostConfig = append(hostConfig, `"Mounts":`+tc.mounts)
			}
			raw, err := recreateBody(`[{"Config":{},"HostConfig":{`+strings.Join(hostConfig, ",")+`},"Mounts":`+tc.inspected+`}]`, "redis:7")
			if err != nil {
				t.Fatalf("recreateBody: %v", err)
			}
			var body struct {
				HostConfig struct {
					Mounts      []map[string]any  `json:"Mounts"`
					VolumesFrom []string          `json:"VolumesFrom"`
					Tmpfs       map[string]string `json:"Tmpfs"`
				} `json:"HostConfig"`
			}
			if err := json.Unmarshal(raw, &body); err != nil {
				t.Fatal(err)
			}
			var want []map[string]any
			if tc.want != "" {
				if err := json.Unmarshal([]byte(tc.want), &want); err != nil {
					t.Fatal(err)
				}
			}
			if !reflect.DeepEqual(body.HostConfig.Mounts, want) {
				t.Errorf("mounts = %v\nerwartet %v", body.HostConfig.Mounts, want)
			}
			if len(body.HostConfig.VolumesFrom) != 1 || len(body.HostConfig.Tmpfs) != 1 {
				t.Errorf("VolumesFrom oder Tmpfs verloren: %+v", body.HostConfig)
			}
		})
	}
}

func TestRecreateBodyRejectsOtherThanOneContainer(t *testing.T) {
	if _, err := recreateBody(`[]`, "redis:7"); err == nil {
		t.Error("leere inspect-ausgabe muss abgewiesen werden")
	}
	if _, err := recreateBody(`kein json`, "redis:7"); err == nil {
		t.Error("kaputte inspect-ausgabe muss abgewiesen werden")
	}
}

// Das Skript holt das neue Image zuerst, benennt den alten Container nur um,
// erstellt den neuen aus dem Body und stellt bei jedem Fehler den alten wieder
// her. Das überholte Image geht ohne -f weg.
func TestRecreateScriptOrderAndRollback(t *testing.T) {
	script := recreateScript("cache", "redis:7", "sha256:old")

	pull := strings.Index(script, "docker pull 'redis:7'")
	stop := strings.Index(script, "docker stop 'cache'")
	create := strings.Index(script, "--unix-socket /var/run/docker.sock")
	if pull < 0 || stop < 0 || create < 0 || !(pull < stop && stop < create) {
		t.Fatalf("reihenfolge falsch (pull %d, stop %d, create %d):\n%s", pull, stop, create, script)
	}
	if !strings.Contains(script, "docker rename 'cache' 'cache.lcm-old'") {
		t.Error("alter container wird nicht zuerst umbenannt")
	}
	if !strings.Contains(script, "docker rename 'cache.lcm-old' 'cache'") || !strings.Contains(script, "docker start 'cache'") {
		t.Error("rollback fehlt")
	}
	if !strings.Contains(script, "docker image rm 'sha256:old' >/dev/null 2>&1") || strings.Contains(script, "image rm -f") {
		t.Errorf("überholtes image muss ohne -f entfernt werden:\n%s", script)
	}
	// Der Body kommt von stdin, und kein Schritt davor verbraucht sie.
	if !strings.Contains(script, "--data-binary @-") {
		t.Errorf("create-anfrage wird nicht von stdin gelesen:\n%s", script)
	}
	for _, step := range []string{"docker pull 'redis:7' >/dev/null </dev/null", "docker stop 'cache' >/dev/null </dev/null"} {
		if !strings.Contains(script, step) {
			t.Errorf("%q fehlt:\n%s", step, script)
		}
	}
}

func TestRecreateScriptWithoutOldImageID(t *testing.T) {
	script := recreateScript("cache", "redis:7", "")
	if strings.Contains(script, "docker image rm") {
		t.Errorf("ohne alte image-id darf nichts gelöscht werden:\n%s", script)
	}
}

func TestValidDockerScope(t *testing.T) {
	for _, ok := range []string{"", "  ", "webshop", "web-1", "cache.v2"} {
		if !validDockerScope(ok) {
			t.Errorf("%q sollte gültig sein", ok)
		}
	}
	for _, bad := range []string{"a b", "x;rm -rf /", "$(id)", "-x"} {
		if validDockerScope(bad) {
			t.Errorf("%q sollte abgewiesen werden", bad)
		}
	}
}

func TestInspectImageRef(t *testing.T) {
	ref, autoRemove, err := inspectImageRef(inspectStandalone)
	if err != nil || ref != "redis:7" || autoRemove {
		t.Errorf("ref = %q, --rm = %v, err = %v", ref, autoRemove, err)
	}
	ref, autoRemove, _ = inspectImageRef(`[{"Config":{"Image":"sha256:abc"},"HostConfig":{"AutoRemove":true}}]`)
	if ref != "sha256:abc" || !autoRemove {
		t.Errorf("auch eine ID wird unverändert geliefert, damit der Aufrufer sie erkennt: %q, --rm %v", ref, autoRemove)
	}
	if _, _, err := inspectImageRef(`nix`); err == nil {
		t.Error("kaputte Ausgabe muss abgewiesen werden")
	}
}

// fakeDocker führt je Container eine Datei mit seinem Zustand. fail-rename und
// fail-create lassen den jeweiligen Schritt scheitern.
const fakeDocker = `d=@DIR@
case "$1" in
    container) [ -f "$d/$3" ] ;;
    stop) echo stopped > "$d/$2" ;;
    start) [ -f "$d/$2" ] && echo running > "$d/$2" ;;
    rename) [ ! -f "$d/fail-rename" ] && [ ! -f "$d/$3" ] && mv "$d/$2" "$d/$3" ;;
    rm) shift; [ "$1" = -f ] && shift; rm -f "$d/$1" ;;
esac
`

// TestRecreateScriptLaesstNieGestopptZurueck führt das Skript mit einem
// nachgestellten docker aus: Scheitert ein Schritt, läuft der alte Container.
func TestRecreateScriptLaesstNieGestopptZurueck(t *testing.T) {
	cases := map[string]struct {
		setup       string // zusätzliche Datei im Docker-Zustand
		ok          bool
		output      string
		keepsBackup bool
	}{
		"rest aus früherem lauf":  {setup: "cache.lcm-old", output: "cache.lcm-old ist schon vorhanden", keepsBackup: true},
		"umbenennen scheitert":    {setup: "fail-rename", output: "läuft wieder"},
		"neuer startet nicht":     {setup: "fail-create"},
		"erfolgreicher austausch": {ok: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			box := newScriptBox(t, "runuser")
			box.write("docker/cache", "running\n", 0o644)
			if tc.setup != "" {
				box.write("docker/"+tc.setup, "stopped\n", 0o644)
			}
			box.fake("docker", strings.Replace(fakeDocker, "@DIR@", box.path("docker"), 1))
			box.fake("curl", "cat >/dev/null\n[ -f "+box.path("docker/fail-create")+" ] && exit 22\necho created > "+box.path("docker/cache")+"\n")

			code, out := box.run(recreateScript("cache", "redis:7", "sha256:old"), "{}")

			if (code == 0) != tc.ok || !strings.Contains(out, tc.output) {
				t.Errorf("exit %d, ausgabe %q", code, out)
			}
			if got := box.read("docker/cache"); got != "running\n" {
				t.Errorf("container %q, erwartet laufend", got)
			}
			if got := box.read("docker/cache.lcm-old"); (got != "") != tc.keepsBackup {
				t.Errorf("cache.lcm-old: %q", got)
			}
		})
	}
}
