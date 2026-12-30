package services

import "strings"

// Damit die Regeln von LCM einen Neustart überstehen, muss der Dienst nftables
// beim Systemstart laufen. Der lädt die Grundkonfiguration der Distribution, und
// die sperrt auf Alpine alles samt SSH, auf Arch alles außer Port 22. Galt sie
// bisher nicht, darf LCM sie auch nicht in Kraft setzen: Der Dienst lädt dann
// nur die Regeln von LCM.

const (
	nftSystemdOverride = "/etc/systemd/system/nftables.service.d/lcm.conf"
	nftOpenRCConfig    = "/etc/conf.d/nftables"
	// nftOpenRCMark kennzeichnet die Zeile von LCM in nftOpenRCConfig.
	nftOpenRCMark = "# von LCM: nur LCMs Regeln laden"
)

// nftDormantFunc nennt eine Tabelle der Grundkonfiguration, die gerade nicht
// geladen ist. Ohne Familie gehört eine Tabelle zu ip.
const nftDormantFunc = `lcm_nft_dormant() {
  cat /etc/nftables.conf /etc/nftables.nft 2>/dev/null |
    sed -nE 's/^[[:space:]]*table[[:space:]]+(([a-z0-9]+)[[:space:]]+)?([A-Za-z0-9_.-]+)[[:space:]]*\{.*/\3 \2/p' |
    while read -r lcm_name lcm_family; do
      nft list table "${lcm_family:-ip}" "$lcm_name" >/dev/null 2>&1 || echo "${lcm_family:-ip} $lcm_name"
    done
}`

// nftBootScript schaltet den Dienst für den Systemstart ein.
func nftBootScript() string {
	return strings.Join([]string{
		nftDormantFunc,
		`if [ -n "$(lcm_nft_dormant)" ]; then`,
		`  if command -v systemctl >/dev/null 2>&1; then`,
		`    lcm_nft=$(command -v nft)`,
		`    mkdir -p ` + strings.TrimSuffix(nftSystemdOverride, "/lcm.conf"),
		`    printf '%s\n' '` + nftOpenRCMark + `' '[Service]' 'ExecStart=' "ExecStart=$lcm_nft -f ` + nftConfigPath + `" 'ExecReload=' "ExecReload=$lcm_nft -f ` + nftConfigPath + `" > ` + nftSystemdOverride,
		`    systemctl daemon-reload >/dev/null 2>&1 || true`,
		`  elif ! grep -qF '` + nftOpenRCMark + `' ` + nftOpenRCConfig + ` 2>/dev/null; then`,
		`    printf '\nrules_file="` + nftConfigPath + `" %s\n' '` + nftOpenRCMark + `' >> ` + nftOpenRCConfig,
		`  fi`,
		`  echo "LCM: Beim Systemstart laedt nftables nur die Regeln von LCM. Die Grundkonfiguration ($(lcm_nft_dormant | head -n 1)) gilt hier nicht und bleibt aus."`,
		`fi`,
		"systemctl enable nftables >/dev/null 2>&1 || rc-update add nftables default >/dev/null 2>&1 || true",
	}, "\n")
}

// nftBootOffScript nimmt das beim Deaktivieren zurück: Der Dienst bleibt nur
// eingeschaltet, wenn er Regeln lädt, die schon gelten. Sonst setzte der
// nächste Neustart die Grundkonfiguration in Kraft.
func nftBootOffScript() string {
	return strings.Join([]string{
		nftDormantFunc,
		`if [ -f ` + nftSystemdOverride + ` ] || grep -qF '` + nftOpenRCMark + `' ` + nftOpenRCConfig + ` 2>/dev/null || [ -n "$(lcm_nft_dormant)" ]; then`,
		`  systemctl disable nftables >/dev/null 2>&1 || rc-update del nftables default >/dev/null 2>&1 || true`,
		`  rm -f ` + nftSystemdOverride,
		`  [ ! -f ` + nftOpenRCConfig + ` ] || sed -i '/` + nftOpenRCMark + `/d' ` + nftOpenRCConfig,
		`  systemctl daemon-reload >/dev/null 2>&1 || true`,
		`fi`,
	}, "\n")
}
