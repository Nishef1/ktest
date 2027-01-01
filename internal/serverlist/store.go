package serverlist

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	ManualGroup = "manual"
	maxServers  = 5000
)

type Group struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	URL     string   `json:"url,omitempty"`
	Updated int64    `json:"updated,omitempty"`
	Skipped int      `json:"skipped,omitempty"`
	Links   []string `json:"links"`
}

type List struct {
	Groups []Group           `json:"groups"`
	Via    map[string]string `json:"via,omitempty"`
	Names  map[string]string `json:"names,omitempty"`
}

func path(dir string) string { return filepath.Join(dir, "servers", "list.json") }

func Load(dir string) (List, error) {
	raw, err := os.ReadFile(path(dir))
	if errors.Is(err, os.ErrNotExist) {
		return List{}, nil
	}
	if err != nil {
		return List{}, err
	}
	var list List
	if err := json.Unmarshal(raw, &list); err != nil {
		return List{}, errors.New("the saved server list cannot be read")
	}
	return list, nil
}

func (l List) Save(dir string) error {
	total := 0
	for _, group := range l.Groups {
		total += len(group.Links)
	}
	if total > maxServers {
		return errors.New("there are too many servers; remove a subscription first")
	}
	raw, err := json.Marshal(l)
	if err != nil {
		return err
	}
	target := path(dir)
	if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(target), "list-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if err := errors.Join(file.Chmod(0600), write(file, raw), file.Sync(), file.Close()); err != nil {
		return err
	}
	return os.Rename(file.Name(), target)
}

func write(file *os.File, raw []byte) error {
	_, err := file.Write(raw)
	return err
}

func (l *List) Find(id string) *Group {
	for i := range l.Groups {
		if l.Groups[i].ID == id {
			return &l.Groups[i]
		}
	}
	return nil
}

func (g Group) Servers() []Server {
	servers := make([]Server, 0, len(g.Links))
	for _, link := range g.Links {
		if server, err := ParseLink(link); err == nil {
			servers = append(servers, server)
		}
	}
	return servers
}

func (l List) Server(id string) (Server, bool) {
	for _, group := range l.Groups {
		for _, server := range group.Servers() {
			if server.ID == id {
				return server, true
			}
		}
	}
	return Server{}, false
}

func (g *Group) Replace(servers []Server, skipped int, now time.Time) {
	g.Links = make([]string, 0, len(servers))
	for _, server := range servers {
		g.Links = append(g.Links, server.Link)
	}
	g.Updated, g.Skipped = now.Unix(), skipped
}

func (g *Group) Add(servers []Server) int {
	known := map[string]bool{}
	for _, server := range g.Servers() {
		known[server.ID] = true
	}
	added := 0
	for _, server := range servers {
		if !known[server.ID] {
			known[server.ID] = true
			g.Links = append(g.Links, server.Link)
			added++
		}
	}
	return added
}

func (l *List) Remove(groupID string) bool {
	for i := range l.Groups {
		if l.Groups[i].ID == groupID {
			l.Groups = append(l.Groups[:i], l.Groups[i+1:]...)
			return true
		}
	}
	return false
}

func (l *List) RemoveServer(groupID, serverID string) bool {
	group := l.Find(groupID)
	if group == nil {
		return false
	}
	for i, link := range group.Links {
		if server, err := ParseLink(link); err == nil && server.ID == serverID {
			group.Links = append(group.Links[:i], group.Links[i+1:]...)
			return true
		}
	}
	return false
}

func NewGroup(name, rawURL string) (Group, error) {
	id := make([]byte, 6)
	if _, err := rand.Read(id); err != nil {
		return Group{}, err
	}
	name = clean(name, 60)
	if name == "" && rawURL != "" {
		if u, err := url.Parse(rawURL); err == nil {
			name = clean(first(fragmentName(u), u.Hostname()), 60)
		}
	}
	if name == "" {
		return Group{}, errors.New("enter a name for the group")
	}
	return Group{ID: hex.EncodeToString(id), Name: name, URL: rawURL, Links: []string{}}, nil
}

func fragmentName(u *url.URL) string { return strings.TrimSpace(u.Fragment) }

func CheckURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 4096 || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return "", errors.New("enter a subscription link that starts with https://")
	}
	return raw, nil
}
