package config

import "singbox-watchdog/internal/i18n"

var presetHints = map[string]i18n.Message{
	"anyconnect":      {Russian: "Запустите Cisco AnyConnect и подключитесь к нужному профилю.", English: "Start Cisco AnyConnect and connect using the required profile."},
	"openvpn-gui":     {Russian: "Запустите OpenVPN GUI и подключитесь к нужному .ovpn профилю.", English: "Start OpenVPN GUI and connect using the required .ovpn profile."},
	"openvpn-connect": {Russian: "Запустите OpenVPN Connect, импортируйте профиль и подключитесь.", English: "Start OpenVPN Connect, import the profile, and connect."},
	"v2rayn":          {Russian: "Запустите v2rayN и убедитесь, что SOCKS-порт слушается.", English: "Start v2rayN and check that its SOCKS port is listening."},
	"karing":          {Russian: "Запустите Karing в proxy/system-proxy mode: TUN выключен, rule-based proxy port 3067 включён.", English: "Start Karing in proxy or system proxy mode. Turn off TUN and enable the rule-based proxy on port 3067."},
	"hiddify":         {Russian: "Запустите Hiddify App, подключите профиль и убедитесь, что локальный mixed/SOCKS-порт включён.", English: "Start Hiddify App, connect the profile, and enable the local mixed or SOCKS port."},
	"throne":          {Russian: "Запустите Throne, подключите профиль и убедитесь, что локальный SOCKS-порт включён.", English: "Start Throne, connect the profile, and enable the local SOCKS port."},
	"happ":            {Russian: "Запустите Happ, подключите профиль и убедитесь, что локальный SOCKS-порт включён (TUN выключен).", English: "Start Happ and connect the profile. Enable the local SOCKS port and turn off TUN."},
	"amneziawg":       {Russian: "Запустите AmneziaWG и подключите нужный туннель.", English: "Start AmneziaWG and connect the required tunnel."},
}

// These hints also appear in older configs based on config.example.yaml.
var exampleHints = []i18n.Message{
	{Russian: "Если CLI не поднимает VPN, откройте AnyConnect вручную и проверьте сохранённые credentials.", English: "If the CLI cannot connect, open AnyConnect and check its saved credentials."},
	{Russian: "Запустите Cisco AnyConnect и подключитесь к профилю \"Corp VPN\".", English: "Start Cisco AnyConnect and connect to the \"Corp VPN\" profile."},
	{Russian: "Запустите OpenVPN GUI и подключитесь к профилю home.ovpn.", English: "Start OpenVPN GUI and connect to the home.ovpn profile."},
	{Russian: "Запустите v2rayN и убедитесь, что SOCKS слушает 10808.", English: "Start v2rayN and check that its SOCKS proxy is listening on port 10808."},
	{Russian: "Запустите Happ, подключите профиль и включите локальный SOCKS 10808 (TUN выключен).", English: "Start Happ and connect the profile. Enable the local SOCKS proxy on port 10808 and turn off TUN."},
}

// PresetHint returns a stable value for the preset template, independent of
// the active language. DisplayClientHint also recognizes older saved values.
func PresetHint(id string) string { return presetHints[id].Russian }

// DisplayClientHint translates built-in copy while retaining text supplied
// by the operator.
func DisplayClientHint(value string) string {
	if value == "" {
		return ""
	}
	for _, hint := range presetHints {
		if value == hint.Russian || value == hint.English {
			return hint.String()
		}
	}
	for _, hint := range exampleHints {
		if value == hint.Russian || value == hint.English {
			return hint.String()
		}
	}
	return value
}
