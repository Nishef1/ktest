package serverlist

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

type Server struct {
	ID            string
	Link          string
	Name          string
	Protocol      string
	Address       string
	Port          int
	User          string
	Secret        string
	Method        string
	Flow          string
	Encryption    string
	Network       string
	Security      string
	SNI           string
	Fingerprint   string
	ALPN          []string
	PublicKey     string
	ShortID       string
	SpiderX       string
	MLDSA         string
	Host          string
	Path          string
	HeaderType    string
	Mode          string
	Extra         json.RawMessage
	AllowInsecure bool
	PreShared     string
	Local         []string
	DNS           []string
	Reserved      []int
	MTU           int
	KeepAlive     int
	PrivateKey    string
	HostKey       string
	Identity      string
	Certificate   string
}

var errUnsupported = errors.New("this kind of server is not supported")

const maxLink = 16384

func ParseLink(raw string) (Server, error) {
	raw = strings.TrimSpace(raw)
	if len(raw) > maxLink {
		return Server{}, errors.New("the server link is too long")
	}
	scheme, _, ok := strings.Cut(raw, "://")
	if !ok {
		return Server{}, errors.New("this is not a server link")
	}
	var s Server
	var err error
	switch strings.ToLower(scheme) {
	case "vless":
		s, err = parseStandard(raw, "vless")
	case "trojan":
		s, err = parseStandard(raw, "trojan")
	case "vmess":
		s, err = parseVMess(raw)
	case "ss":
		s, err = parseShadowsocks(raw)
	case "socks", "socks5":
		s, err = parseSOCKS(raw)
	case "wireguard", "wg":
		s, err = parseWireGuard(raw)
	case "ssh":
		s, err = parseSSH(raw)
	case "ikev2":
		s, err = parseIKEv2(raw)
	default:
		return Server{}, fmt.Errorf("%s: %w", clean(scheme, 24), errUnsupported)
	}
	if err != nil {
		return Server{}, err
	}
	if s.Address == "" || s.Port < 1 || s.Port > 65535 || strings.ContainsAny(s.Address, " /\\@\"'<>\r\n\t") {
		return Server{}, errors.New("the server link has no valid address and port")
	}
	if err := s.check(); err != nil {
		return Server{}, err
	}
	s.Link = raw
	s.Name = clean(s.Name, 120)
	if s.Name == "" {
		s.Name = net.JoinHostPort(s.Address, strconv.Itoa(s.Port))
	}
	base, _, _ := strings.Cut(raw, "#")
	if s.Protocol == "vmess" {
		unnamed := s
		unnamed.Name, unnamed.Link = "", ""
		encoded, err := json.Marshal(unnamed)
		if err != nil {
			return Server{}, err
		}
		base = string(encoded)
	}
	sum := sha256.Sum256([]byte(base))
	s.ID = hex.EncodeToString(sum[:8])
	return s, nil
}

func (s *Server) check() error {
	switch s.Network {
	case "", "raw":
		s.Network = "tcp"
	case "splithttp":
		s.Network = "xhttp"
	case "websocket":
		s.Network = "ws"
	case "mkcp":
		s.Network = "kcp"
	}
	switch s.Network {
	case "tcp", "ws", "grpc", "httpupgrade", "xhttp", "kcp":
	default:
		return fmt.Errorf("transport %s: %w", clean(s.Network, 24), errUnsupported)
	}
	switch s.Security {
	case "", "none":
		s.Security = "none"
	case "tls":
	case "reality":
		if s.PublicKey == "" {
			return errors.New("the Reality server link has no public key")
		}
		if s.Network == "ws" || s.Network == "httpupgrade" || s.Network == "kcp" {
			return errors.New("Reality cannot be used with this transport")
		}
	default:
		return fmt.Errorf("security %s: %w", clean(s.Security, 24), errUnsupported)
	}
	if s.Flow != "" && s.Flow != "xtls-rprx-vision" && s.Flow != "xtls-rprx-vision-udp443" {
		return fmt.Errorf("flow %s: %w", clean(s.Flow, 32), errUnsupported)
	}
	if s.Security == "none" && (s.Protocol == "trojan" || s.Protocol == "vless" && s.Encryption == "none") && !privateAddress(s.Address) {
		return errors.New("this server has no encryption, so the core refuses it")
	}
	if s.Protocol != "socks" && s.Protocol != "ssh" && s.Protocol != "ikev2" && s.Secret == "" {
		return errors.New("the server link has no ID or password")
	}
	return nil
}

func privateAddress(address string) bool {
	ip := net.ParseIP(address)
	return ip != nil && (ip.IsPrivate() || ip.IsLoopback())
}

func splitHost(u *url.URL) (string, int, error) {
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		return "", 0, errors.New("the server link has no valid port")
	}
	return u.Hostname(), port, nil
}

func parseURL(raw string) (*url.URL, string, error) {
	base, fragment, _ := strings.Cut(raw, "#")
	u, err := url.Parse(base)
	if err != nil {
		return nil, "", errors.New("the server link is not valid")
	}
	name, err := url.PathUnescape(fragment)
	if err != nil {
		name = fragment
	}
	return u, name, nil
}

func first(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func parseStandard(raw, protocol string) (Server, error) {
	u, name, err := parseURL(raw)
	if err != nil {
		return Server{}, err
	}
	s := Server{Protocol: protocol, Name: name}
	if s.Address, s.Port, err = splitHost(u); err != nil {
		return Server{}, err
	}
	if u.User != nil {
		s.Secret = u.User.Username()
		if rest, ok := u.User.Password(); ok {
			s.Secret += ":" + rest
		}
	}
	q := u.Query()
	s.Network = strings.ToLower(q.Get("type"))
	s.Security = strings.ToLower(q.Get("security"))
	if protocol == "trojan" && s.Security == "" {
		s.Security = "tls"
	}
	s.Flow = q.Get("flow")
	s.Encryption = first(q.Get("encryption"), "none")
	s.SNI = first(q.Get("sni"), q.Get("peer"))
	s.Fingerprint = q.Get("fp")
	s.ALPN = splitList(q.Get("alpn"))
	s.PublicKey, s.ShortID, s.SpiderX, s.MLDSA = q.Get("pbk"), q.Get("sid"), q.Get("spx"), q.Get("pqv")
	s.Host, s.Path, s.Mode = q.Get("host"), q.Get("path"), q.Get("mode")
	s.HeaderType = q.Get("headerType")
	if s.Network == "grpc" {
		s.Path, s.Host = q.Get("serviceName"), q.Get("authority")
	}
	if s.Network == "kcp" || s.Network == "mkcp" {
		s.Path = q.Get("seed")
	}
	if extra := q.Get("extra"); extra != "" {
		if !json.Valid([]byte(extra)) {
			return Server{}, errors.New("the XHTTP settings in the server link are not valid")
		}
		s.Extra = json.RawMessage(extra)
	}
	s.AllowInsecure = truthy(first(q.Get("allowInsecure"), q.Get("insecure")))
	return s, nil
}

func truthy(value string) bool { return value == "1" || strings.EqualFold(value, "true") }

func splitList(raw string) []string {
	var out []string
	for _, item := range strings.Split(raw, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

type looseText string

func (l *looseText) UnmarshalJSON(raw []byte) error {
	if len(raw) > 0 && raw[0] == '"' {
		var text string
		if err := json.Unmarshal(raw, &text); err != nil {
			return err
		}
		*l = looseText(strings.TrimSpace(text))
		return nil
	}
	if string(raw) != "null" {
		*l = looseText(raw)
	}
	return nil
}

func parseVMess(raw string) (Server, error) {
	body, fragment, _ := strings.Cut(raw[len("vmess://"):], "#")
	decoded, err := decodeBase64(body)
	if err != nil {
		if strings.Contains(body, "@") {
			s, err := parseStandard(raw, "vmess")
			s.Method, s.Encryption = first(s.Encryption, "auto"), ""
			if s.Method == "none" {
				s.Method = "auto"
			}
			return s, err
		}
		return Server{}, errors.New("the VMess link is not valid")
	}
	var v struct {
		Name     looseText `json:"ps"`
		Address  looseText `json:"add"`
		Port     looseText `json:"port"`
		ID       looseText `json:"id"`
		AlterID  looseText `json:"aid"`
		Method   looseText `json:"scy"`
		Network  looseText `json:"net"`
		Type     looseText `json:"type"`
		Host     looseText `json:"host"`
		Path     looseText `json:"path"`
		TLS      looseText `json:"tls"`
		SNI      looseText `json:"sni"`
		ALPN     looseText `json:"alpn"`
		FP       looseText `json:"fp"`
		Insecure looseText `json:"allowInsecure"`
	}
	if err := json.Unmarshal(decoded, &v); err != nil {
		return Server{}, errors.New("the VMess link is not valid")
	}
	if v.AlterID != "" && v.AlterID != "0" {
		return Server{}, errors.New("old VMess servers with an alter ID are not supported")
	}
	port, err := strconv.Atoi(string(v.Port))
	if err != nil {
		return Server{}, errors.New("the server link has no valid port")
	}
	name := string(v.Name)
	if name == "" {
		name, _ = url.PathUnescape(fragment)
	}
	s := Server{
		Protocol: "vmess", Name: name, Address: strings.Trim(string(v.Address), "[]"), Port: port,
		Secret: string(v.ID), Method: first(string(v.Method), "auto"), Network: strings.ToLower(string(v.Network)),
		Security: strings.ToLower(string(v.TLS)), SNI: string(v.SNI), ALPN: splitList(string(v.ALPN)),
		Fingerprint: string(v.FP), Host: string(v.Host), Path: string(v.Path), AllowInsecure: truthy(string(v.Insecure)),
	}
	switch s.Network {
	case "grpc":
		if v.Type == "multi" {
			s.Mode = "multi"
		}
	case "xhttp", "splithttp":
		s.Mode = string(v.Type)
	default:
		s.HeaderType = string(v.Type)
	}
	return s, nil
}

func parseShadowsocks(raw string) (Server, error) {
	body, fragment, _ := strings.Cut(raw[len("ss://"):], "#")
	name, err := url.PathUnescape(fragment)
	if err != nil {
		name = fragment
	}
	if !strings.Contains(body, "@") {
		plain, _, _ := strings.Cut(body, "?")
		decoded, err := decodeBase64(strings.TrimSuffix(plain, "/"))
		if err != nil {
			return Server{}, errors.New("the Shadowsocks link is not valid")
		}
		body = string(decoded)
	}
	at := strings.LastIndex(body, "@")
	if at < 0 {
		return Server{}, errors.New("the Shadowsocks link is not valid")
	}
	account, place := body[:at], body[at+1:]
	u, err := url.Parse("ss://" + place)
	if err != nil {
		return Server{}, errors.New("the Shadowsocks link is not valid")
	}
	if u.Query().Get("plugin") != "" {
		return Server{}, fmt.Errorf("Shadowsocks plugins: %w", errUnsupported)
	}
	if !strings.Contains(account, ":") {
		unescaped, err := url.PathUnescape(account)
		if err != nil {
			unescaped = account
		}
		if decoded, err := decodeBase64(unescaped); err == nil {
			account = string(decoded)
		} else {
			account = unescaped
		}
	} else if unescaped, err := url.PathUnescape(account); err == nil {
		account = unescaped
	}
	method, secret, ok := strings.Cut(account, ":")
	if !ok {
		return Server{}, errors.New("the Shadowsocks link has no method and password")
	}
	s := Server{Protocol: "shadowsocks", Name: name, Method: strings.ToLower(method), Secret: secret}
	switch s.Method {
	case "aes-128-gcm", "aes-256-gcm", "chacha20-poly1305", "chacha20-ietf-poly1305", "xchacha20-poly1305", "xchacha20-ietf-poly1305",
		"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
	default:
		return Server{}, fmt.Errorf("Shadowsocks method %s: %w", clean(s.Method, 32), errUnsupported)
	}
	s.Address, s.Port, err = splitHost(u)
	return s, err
}

func parseSOCKS(raw string) (Server, error) {
	u, name, err := parseURL(raw)
	if err != nil {
		return Server{}, err
	}
	s := Server{Protocol: "socks", Name: name}
	if s.Address, s.Port, err = splitHost(u); err != nil {
		return Server{}, err
	}
	if u.User != nil {
		s.User = u.User.Username()
		var ok bool
		if s.Secret, ok = u.User.Password(); !ok {
			if decoded, err := decodeBase64(s.User); err == nil {
				s.User, s.Secret, _ = strings.Cut(string(decoded), ":")
			}
		}
	}
	return s, nil
}

func decodeBase64(raw string) ([]byte, error) {
	raw = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return -1
		case r == '-':
			return '+'
		case r == '_':
			return '/'
		}
		return r
	}, raw)
	decoded, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(raw, "="))
	if err != nil {
		return nil, err
	}
	if len(decoded) == 0 || !utf8.Valid(decoded) {
		return nil, errors.New("not text")
	}
	return decoded, nil
}

func clean(raw string, limit int) string {
	text := strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == utf8.RuneError || r >= 0x202A && r <= 0x202E || r >= 0x2066 && r <= 0x2069 {
			return -1
		}
		return r
	}, raw))
	if runes := []rune(text); len(runes) > limit {
		text = string(runes[:limit])
	}
	return text
}

func (s Server) Country() string {
	runes := []rune(s.Name)
	for i := 0; i+1 < len(runes); i++ {
		if regional(runes[i]) && regional(runes[i+1]) {
			return string([]rune{'A' + runes[i] - 0x1F1E6, 'A' + runes[i+1] - 0x1F1E6})
		}
	}
	return ""
}

func (s Server) Title() string {
	title := clean(strings.Map(func(r rune) rune {
		if regional(r) {
			return -1
		}
		return r
	}, s.Name), 120)
	title = strings.TrimSpace(strings.TrimLeft(title, "|-·•: "))
	if title == "" {
		return s.Address
	}
	return title
}

func regional(r rune) bool { return r >= 0x1F1E6 && r <= 0x1F1FF }

func (s Server) Detail() string {
	parts := []string{map[string]string{
		"vless": "VLESS", "vmess": "VMess", "trojan": "Trojan", "shadowsocks": "Shadowsocks", "socks": "SOCKS5",
		"wireguard": "WireGuard", "ssh": "SSH", "ikev2": "IKEv2",
	}[s.Protocol]}
	if name := map[string]string{"ws": "WebSocket", "grpc": "gRPC", "httpupgrade": "HTTPUpgrade", "xhttp": "XHTTP", "kcp": "mKCP"}[s.Network]; name != "" {
		parts = append(parts, name)
	}
	switch s.Security {
	case "tls":
		parts = append(parts, "TLS")
	case "reality":
		parts = append(parts, "Reality")
	}
	return strings.Join(parts, " · ")
}

func ParseList(body string) (servers []Server, skipped int) {
	body = strings.TrimSpace(strings.TrimPrefix(body, "\ufeff"))
	if looksLikeWireGuardFile(body) {
		link, err := wireGuardFileLink(body)
		if err != nil {
			return nil, 1
		}
		body = link
	}
	if !strings.Contains(body, "://") {
		decoded, err := decodeBase64(body)
		if err != nil {
			return nil, 0
		}
		body = string(decoded)
	}
	seen := map[string]bool{}
	for line := range strings.FieldsFuncSeq(body, func(r rune) bool { return r == '\n' || r == '\r' }) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		server, err := ParseLink(line)
		if err != nil {
			skipped++
			continue
		}
		if !seen[server.ID] {
			seen[server.ID] = true
			servers = append(servers, server)
		}
	}
	return servers, skipped
}

func ReadText(body string) ([]Server, int, error) {
	body = strings.TrimSpace(strings.TrimPrefix(body, "\ufeff"))
	if looksLikeWireGuardFile(body) {
		link, err := wireGuardFileLink(body)
		if err != nil {
			return nil, 0, err
		}
		body = link
	}
	servers, skipped := ParseList(body)
	if len(servers) > 0 {
		return servers, skipped, nil
	}
	if !strings.ContainsAny(body, "\r\n") {
		if _, err := ParseLink(body); err != nil {
			return nil, skipped, err
		}
	}
	return nil, skipped, errors.New("no usable server link was found in this text")
}
