package front

import (
	"bufio"
	"fmt"
	"net"
	"strings"
)

type Front struct {
	SNI  string
	Dial string
	ECH  string
}

func (f Front) String() string {
	if f.ECH != "" {
		if f.Dial == "" {
			return "ECH (" + f.ECH + ")"
		}
		return "ECH (" + f.ECH + ") @ " + f.Dial
	}
	sni := f.SNI
	if sni == "" {
		sni = "no SNI"
	}
	if f.Dial == "" {
		return sni
	}
	return sni + " @ " + f.Dial
}

type Family struct {
	Name      string
	Domains   []string
	Fronts    []Front
	Verify    []string
	H1Only    []string
	Hints     []string
	Provider  string
	NoStandIn []string
}

func (f *Family) Match(host string) bool {
	host = normalize(host)
	if host == "" || net.ParseIP(host) != nil {
		return false
	}
	for _, d := range f.Domains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

func (f *Family) h1Only(host string) bool {
	host = normalize(host)
	for _, d := range f.H1Only {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

func (f *Family) noStandIn(host string) bool {
	host = normalize(host)
	for _, d := range f.NoStandIn {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

var ownAppDomains = []string{
	"twimg.com", "x.com", "twitter.com", "t.co",
	"instagram.com", "cdninstagram.com", "facebook.com", "fb.com", "fbcdn.net", "fbsbx.com", "messenger.com",
	"whatsapp.com", "whatsapp.net", "threads.net", "threads.com",
	"google.com", "youtube.com", "youtu.be", "youtube-nocookie.com", "ytimg.com", "ggpht.com", "googlevideo.com",
	"gstatic.com", "googleapis.com", "googleusercontent.com", "gvt1.com", "gvt2.com", "android.com",
	"gmail.com", "googlemail.com",
	"discord.com", "discord.gg", "discordapp.com", "reddit.com", "redd.it", "redditmedia.com", "medium.com",
}

func HasOwnApp(host string) bool {
	host = normalize(host)
	for _, d := range ownAppDomains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

func normalize(h string) string { return strings.ToLower(strings.TrimSuffix(h, ".")) }

func DefaultFamilies() []Family {
	return []Family{
		{
			Name:     "google",
			Provider: "google",
			Domains: []string{
				"google.com", "youtube.com", "youtu.be", "youtube-nocookie.com", "ytimg.com",
				"ggpht.com", "googlevideo.com", "gstatic.com", "googleapis.com",
				"googleusercontent.com", "gvt1.com", "gvt2.com", "android.com",
				"gmail.com", "googlemail.com", "withgoogle.com",
			},
			Fronts: []Front{
				{SNI: "www.google.com"},
				{SNI: "www.google.com", Dial: "www.google.com"},
				{SNI: "www.gstatic.com", Dial: "www.google.com"},
				{SNI: "www.googleapis.com", Dial: "www.google.com"},
			},
			Verify:    []string{"www.google.com", "www.youtube.com", "www.googlevideo.com", "www.gstatic.com", "www.googleapis.com", "dns.google"},
			H1Only:    []string{"googlevideo.com"},
			NoStandIn: []string{"googlevideo.com"},
		},
		{
			Name:     "meta",
			Provider: "meta",
			Domains: []string{
				"facebook.com", "fb.com", "fbcdn.net", "fbsbx.com", "instagram.com", "cdninstagram.com",
				"whatsapp.com", "whatsapp.net", "meta.com", "messenger.com", "threads.net", "threads.com", "oculus.com",
			},
			Fronts: []Front{
				{SNI: "www.microsoft.com"},
				{SNI: ""},
				{SNI: "www.microsoft.com", Dial: "www.facebook.com"},
			},
			Hints: []string{"57.144.194.34", "57.144.200.1", "57.144.194.141"},
			Verify: []string{
				"www.facebook.com", "www.instagram.com", "www.whatsapp.com", "www.whatsapp.net", "www.fb.com",
				"www.meta.com", "www.messenger.com", "www.fbcdn.net", "www.cdninstagram.com", "www.oculus.com",
			},
		},
		{
			Name:    "twimg",
			Domains: []string{"abs.twimg.com", "abs-0.twimg.com", "pbs.twimg.com", "video.twimg.com", "ton.twimg.com"},
			Fronts:  []Front{{SNI: "pypi.org"}, {SNI: "www.python.org"}},
			Hints:   []string{"146.75.104.159", "146.75.104.158"},
			Verify:  []string{"twimg.com", "abs.twimg.com"},
			// Photo transfers on these edges can stall mid-body over HTTP/2.
			H1Only: []string{"pbs.twimg.com"},
		},
		{
			Name:    "discord",
			Domains: []string{"discord.com", "discord.gg", "discordapp.com"},
			Fronts:  []Front{{}},
			Verify:  []string{"discord.com"},
		},
		{
			Name:     "cloudflare",
			Provider: "cloudflare",
			Domains: []string{
				"x.com", "twitter.com", "t.co", "twimg.com", "discord.com", "discord.gg",
				"discordapp.com", "medium.com", "npmjs.com",
			},
			Fronts: []Front{{ECH: CloudflareECH}},
			Hints:  []string{"162.159.140.229", "172.66.0.227", "188.114.99.0", "172.66.157.237", "104.18.37.127"},
		},
		{
			Name:    "discord",
			Domains: []string{"discord.com", "discord.gg", "discordapp.com"},
			Fronts:  []Front{{}},
			Verify:  []string{"discord.com"},
		},
		{
			Name:     "fastly",
			Provider: "fastly",
			Domains: []string{
				"reddit.com", "redd.it", "redditmedia.com", "redditstatic.com", "redditspace.com",
				"redditinc.com", "redditblog.com", "reddithelp.com", "cnn.com", "cnn.io", "buzzfeed.com",
				"pypi.org", "pythonhosted.org", "python.org", "flathub.org",
			},
			Fronts: []Front{
				{SNI: "pypi.org", Dial: "pypi.org"},
				{SNI: "www.python.org", Dial: "www.python.org"},
				{SNI: "github.githubassets.com", Dial: "github.githubassets.com"},
			},
			Verify: []string{
				"www.python.org", "pypi.org", "fastly.com", "www.fastly.com", "developer.fastly.com",
				"reddit.com", "www.reddit.com", "githubassets.com", "github.githubassets.com", "github.com",
				"githubusercontent.com", "files.pythonhosted.org",
			},
		},
	}
}

const CloudflareECH = "cloudflare-ech.com"

func PermittedDomains(fams []Family) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range fams {
		for _, d := range f.Domains {
			if !seen[d] {
				seen[d] = true
				out = append(out, d)
			}
		}
	}
	return out
}

func Lookup(fams []Family, host string) *Family {
	for i := range fams {
		if fams[i].Match(host) {
			return &fams[i]
		}
	}
	return nil
}

func LookupAll(fams []Family, host string) []*Family {
	var out []*Family
	for i := range fams {
		if fams[i].Match(host) {
			out = append(out, &fams[i])
		}
	}
	return out
}

func Uncovered(fams []Family, permitted []string) []string {
	have := map[string]bool{}
	for _, p := range permitted {
		have[p] = true
	}
	var out []string
	for _, d := range PermittedDomains(fams) {
		if !have[d] {
			out = append(out, d)
		}
	}
	return out
}

func ParseFronts(text string) (map[string][]Front, error) {
	out := map[string][]Front{}
	sc := bufio.NewScanner(strings.NewReader(text))
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		cols := strings.Fields(line)
		if len(cols) < 2 || len(cols) > 3 {
			return nil, fmt.Errorf("line %d: want \"family sni [dial]\"", n)
		}
		fr := Front{SNI: strings.ToLower(cols[1])}
		if fr.SNI == "-" {
			fr.SNI = ""
		}
		switch {
		case len(cols) == 3 && cols[2] == "@own":
		case len(cols) == 3:
			fr.Dial = strings.ToLower(cols[2])
		default:
			fr.Dial = fr.SNI
		}
		out[strings.ToLower(cols[0])] = append(out[strings.ToLower(cols[0])], fr)
	}
	return out, sc.Err()
}

func WithFronts(fams []Family, extra map[string][]Front) []Family {
	out := make([]Family, len(fams))
	copy(out, fams)
	for i := range out {
		if more := extra[out[i].Name]; len(more) > 0 {
			out[i].Fronts = append(append([]Front(nil), more...), out[i].Fronts...)
		}
	}
	return out
}
