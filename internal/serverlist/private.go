package serverlist

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/Nishef1/ktest/internal/awg"
)

const (
	defaultWireGuardMTU = 1280
	chainedWireGuardMTU = 1160
)

func wireGuardKey(raw string) (string, error) {
	raw = strings.ReplaceAll(strings.TrimSpace(raw), " ", "+")
	raw = strings.NewReplacer("-", "+", "_", "/").Replace(raw)
	key, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(raw, "="))
	if err != nil || len(key) != 32 {
		return "", errors.New("a WireGuard key is missing or not valid")
	}
	return base64.StdEncoding.EncodeToString(key), nil
}

func parseWireGuard(raw string) (Server, error) {
	u, name, err := parseURL(raw)
	if err != nil {
		return Server{}, err
	}
	s := Server{Protocol: "wireguard", Name: name}
	if s.Address, s.Port, err = splitHost(u); err != nil {
		return Server{}, err
	}
	q := url.Values{}
	for key, values := range u.Query() {
		q[strings.ToLower(key)] = values
	}
	secret := q.Get("privatekey")
	if u.User != nil {
		secret = u.User.Username()
	}
	if s.Secret, err = wireGuardKey(secret); err != nil {
		return Server{}, err
	}
	if s.PublicKey, err = wireGuardKey(first(q.Get("publickey"), q.Get("peerpublickey"))); err != nil {
		return Server{}, err
	}
	if shared := first(q.Get("presharedkey"), q.Get("psk")); shared != "" {
		if s.PreShared, err = wireGuardKey(shared); err != nil {
			return Server{}, err
		}
	}
	for _, text := range splitList(first(q.Get("address"), q.Get("ip"))) {
		address, err := tunnelAddress(text)
		if err != nil {
			return Server{}, err
		}
		s.Local = append(s.Local, address)
	}
	if len(s.Local) == 0 {
		return Server{}, errors.New("the WireGuard settings have no tunnel address")
	}
	for _, text := range splitList(q.Get("dns")) {
		if address, err := netip.ParseAddr(text); err == nil {
			s.DNS = append(s.DNS, address.String())
		}
	}
	if text := q.Get("reserved"); text != "" {
		if s.Reserved, err = reservedBytes(text); err != nil {
			return Server{}, err
		}
	}
	if s.Amnezia, err = awg.Parse(q.Get); err != nil {
		return Server{}, err
	}
	s.MTU = defaultWireGuardMTU
	if text := q.Get("mtu"); text != "" {
		if s.MTU, err = strconv.Atoi(text); err != nil || s.MTU < 576 || s.MTU > 1500 {
			return Server{}, errors.New("the WireGuard MTU must be between 576 and 1500")
		}
	}
	if text := first(q.Get("keepalive"), q.Get("persistentkeepalive")); text != "" {
		if s.KeepAlive, err = strconv.Atoi(text); err != nil || s.KeepAlive < 0 || s.KeepAlive > 65535 {
			return Server{}, errors.New("the WireGuard keepalive is not valid")
		}
	}
	return s, nil
}

func tunnelAddress(text string) (string, error) {
	if prefix, err := netip.ParsePrefix(text); err == nil {
		return netip.PrefixFrom(prefix.Addr(), prefix.Addr().BitLen()).String(), nil
	}
	address, err := netip.ParseAddr(text)
	if err != nil {
		return "", errors.New("the WireGuard tunnel address is not valid")
	}
	return netip.PrefixFrom(address, address.BitLen()).String(), nil
}

func reservedBytes(text string) ([]int, error) {
	bad := errors.New("the WireGuard reserved bytes are not valid")
	if parts := splitList(strings.Trim(text, "[]")); len(parts) == 3 {
		out := make([]int, 3)
		for i, part := range parts {
			value, err := strconv.Atoi(part)
			if err != nil || value < 0 || value > 255 {
				return nil, bad
			}
			out[i] = value
		}
		return out, nil
	}
	decoded, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(text, "="))
	if err != nil || len(decoded) != 3 {
		return nil, bad
	}
	return []int{int(decoded[0]), int(decoded[1]), int(decoded[2])}, nil
}

func looksLikeWireGuardFile(body string) bool {
	lower := strings.ToLower(body)
	return strings.Contains(lower, "[interface]") && strings.Contains(lower, "[peer]")
}

func wireGuardFileLink(body string) (string, error) {
	section, peers, name := "", 0, ""
	values := map[string]string{}
	for line := range strings.Lines(body) {
		line = strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(line, "#"); ok {
			if label, value, found := strings.Cut(rest, "="); found && strings.EqualFold(strings.TrimSpace(label), "name") {
				name = strings.TrimSpace(value)
			}
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(strings.Trim(line, "[] "))
			if section == "peer" {
				peers++
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value, _, _ = strings.Cut(value, " #")
		key = section + "." + strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		if old := values[key]; old != "" {
			value = old + "," + value
		}
		values[key] = value
	}
	if peers != 1 {
		return "", errors.New("a WireGuard file with one peer is supported")
	}
	for _, key := range []string{"headerprotectionkey", "header_protection_key", "randomtrailers", "random_trailers"} {
		if value := strings.ToLower(values["interface."+key]); value != "" && value != "0" && value != "off" && value != "false" {
			return "", fmt.Errorf("this AmneziaWG option: %w", errUnsupported)
		}
	}
	host, port, err := net.SplitHostPort(values["peer.endpoint"])
	if err != nil {
		return "", errors.New("the WireGuard file has no valid endpoint")
	}
	q := url.Values{}
	for key, source := range map[string]string{
		"publickey": "peer.publickey", "presharedkey": "peer.presharedkey", "address": "interface.address",
		"dns": "interface.dns", "mtu": "interface.mtu", "keepalive": "peer.persistentkeepalive", "reserved": "peer.reserved",
	} {
		if value := first(values[source], values[strings.Replace(source, "peer.", "interface.", 1)]); value != "" {
			q.Set(key, strings.ReplaceAll(value, " ", ""))
		}
	}
	for _, key := range awg.Keys {
		if value := values["interface."+key]; value != "" {
			q.Set(key, value)
		}
	}
	if strings.EqualFold(q.Get("keepalive"), "off") {
		q.Del("keepalive")
	}
	u := url.URL{Scheme: "wireguard", User: url.User(values["interface.privatekey"]), Host: net.JoinHostPort(host, port),
		RawQuery: q.Encode(), Fragment: name}
	return u.String(), nil
}

func parseSSH(raw string) (Server, error) {
	u, name, err := parseURL(raw)
	if err != nil {
		return Server{}, err
	}
	s := Server{Protocol: "ssh", Name: name, Address: u.Hostname(), Port: 22}
	if u.Port() != "" {
		if _, s.Port, err = splitHost(u); err != nil {
			return Server{}, err
		}
	}
	if u.User != nil {
		s.User = u.User.Username()
		s.Secret, _ = u.User.Password()
	}
	if s.User == "" {
		return Server{}, errors.New("the SSH link has no username")
	}
	q := u.Query()
	if key := first(q.Get("key"), q.Get("privatekey")); key != "" {
		decoded, err := decodeBase64(key)
		if err != nil || !strings.Contains(string(decoded), "PRIVATE KEY") {
			return Server{}, errors.New("the SSH private key is not valid")
		}
		s.PrivateKey = string(decoded)
	}
	s.HostKey = first(q.Get("hostkey"), q.Get("host_key"))
	if s.HostKey != "" && !strings.HasPrefix(s.HostKey, "SHA256:") {
		return Server{}, errors.New("the SSH host key must be a SHA256 fingerprint")
	}
	if s.Secret == "" && s.PrivateKey == "" {
		return Server{}, errors.New("the SSH server needs a password or a private key")
	}
	return s, nil
}

func SSHLink(name, host string, port int, user, password, privateKey string) (string, error) {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if port == 0 {
		port = 22
	}
	account := url.User(strings.TrimSpace(user))
	if password != "" {
		account = url.UserPassword(strings.TrimSpace(user), password)
	}
	q := url.Values{}
	if privateKey = strings.TrimSpace(privateKey); privateKey != "" {
		q.Set("key", base64.RawURLEncoding.EncodeToString([]byte(privateKey+"\n")))
	}
	link := (&url.URL{Scheme: "ssh", User: account, Host: net.JoinHostPort(host, strconv.Itoa(port)), RawQuery: q.Encode(), Fragment: clean(name, 120)}).String()
	_, err := ParseLink(link)
	return link, err
}

func parseIKEv2(raw string) (Server, error) {
	u, name, err := parseURL(raw)
	if err != nil {
		return Server{}, err
	}
	s := Server{Protocol: "ikev2", Name: name, Address: u.Hostname(), Port: 500}
	if u.Port() != "" && u.Port() != "500" {
		return Server{}, errors.New("IKEv2 always uses port 500")
	}
	if u.User != nil {
		s.User = u.User.Username()
		s.Secret, _ = u.User.Password()
	}
	q := u.Query()
	s.PreShared, s.Identity = q.Get("psk"), q.Get("id")
	if ca := q.Get("ca"); ca != "" {
		decoded, err := decodeBase64(ca)
		if err != nil || !strings.Contains(string(decoded), "BEGIN CERTIFICATE") {
			return Server{}, errors.New("the certificate of the IKEv2 server is not valid")
		}
		s.Certificate = string(decoded)
	}
	if s.PreShared == "" && (s.User == "" || s.Secret == "") {
		return Server{}, errors.New("the IKEv2 server needs a username and password, or a shared key")
	}
	return s, nil
}

func IKEv2Link(name, host, user, password, shared, identity, certificate string) (string, error) {
	u := url.URL{Scheme: "ikev2", Host: strings.TrimSpace(host), Fragment: clean(name, 120)}
	if strings.Count(u.Host, ":") > 1 && !strings.HasPrefix(u.Host, "[") {
		u.Host = "[" + u.Host + "]"
	}
	q := url.Values{}
	if shared != "" {
		q.Set("psk", shared)
	} else {
		u.User = url.UserPassword(strings.TrimSpace(user), password)
	}
	if identity = strings.TrimSpace(identity); identity != "" {
		q.Set("id", identity)
	}
	if certificate = strings.TrimSpace(certificate); certificate != "" {
		q.Set("ca", base64.RawURLEncoding.EncodeToString([]byte(certificate+"\n")))
	}
	u.RawQuery = q.Encode()
	link := u.String()
	_, err := ParseLink(link)
	return link, err
}
