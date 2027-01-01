package quickcheck

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Nishef1/ktest/internal/sockswire"
)

const (
	MediaOpen    = "open"
	MediaBlocked = "blocked"
	MediaUnknown = "unknown"

	mediaSample    = 384 << 10
	mediaUserAgent = "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0 Mobile Safari/537.36 KTest-Connectivity-Check/1.0"
)

type MediaItem struct {
	Kind   string `json:"kind"`
	State  string `json:"state"`
	Detail string `json:"detail"`
	Bytes  int64  `json:"bytes,omitempty"`
}

type MediaPlatform struct {
	Name  string      `json:"name"`
	Items []MediaItem `json:"items"`
}

type mediaProbe struct {
	platform, kind string
	run            func(context.Context, *mediaClient) MediaItem
}

type mediaClient struct {
	http    *http.Client
	socks   string
	once    sync.Once
	channel string
	err     error
}

var (
	telegramFile = regexp.MustCompile(`https://[a-z0-9.-]+\.(?:telesco\.pe|cdn-telegram\.org|telegram-cdn\.org)/file/[^'"\s)<>]+`)
	telegramDCs  = []string{"149.154.167.51", "149.154.175.50", "149.154.175.100", "149.154.167.91", "91.108.56.130"}
)

func mediaProbes() []mediaProbe {
	probes := []mediaProbe{
		{"X", "profile", fetchMedia("https://x.com/X", 1024, true)},
		{"X", "photo", fetchMedia("https://pbs.twimg.com/profile_images/1683899100922511378/5lY42eHs_400x400.jpg", 2048, false)},
		{"X", "video", fetchMedia("https://video.twimg.com/tweet_video/DBMDLy_U0AAqUWP.mp4", 16<<10, false)},
		{"YouTube", "profile", fetchMedia("https://www.youtube.com/@YouTube", 64<<10, true)},
		{"YouTube", "photo", fetchMedia("https://i.ytimg.com/vi/dQw4w9WgXcQ/maxresdefault.jpg", 32<<10, false)},
		{"YouTube", "video", youtubeVideo},
		{"Instagram", "profile", fetchMedia("https://www.instagram.com/instagram/", 1024, true)},
		{"Instagram", "photo and video", answerFrom("https://scontent.cdninstagram.com/")},
		{"Telegram", "chat", telegramChat},
		{"Telegram", "photo", telegramMedia(false)},
		{"Telegram", "video", telegramMedia(true)},
		{"TikTok", "profile", fetchMedia("https://www.tiktok.com/@tiktok", 1024, true)},
		{"TikTok", "photo and video", answerFrom("https://p16-sign-va.tiktokcdn.com/")},
		{"Discord", "photo", fetchMedia("https://cdn.discordapp.com/embed/avatars/0.png", 512, false)},
		{"Discord", "video", answerFrom("https://media.discordapp.net/")},
	}
	return probes
}

func RunMedia(ctx context.Context, socksPort int, budget time.Duration, config *tls.Config) []MediaPlatform {
	return runMedia(ctx, socksPort, budget, config, mediaProbes())
}

func runMedia(parent context.Context, socksPort int, budget time.Duration, config *tls.Config, probes []mediaProbe) []MediaPlatform {
	ctx, cancel := context.WithTimeout(parent, budget)
	defer cancel()
	if config == nil {
		config = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		config = config.Clone()
	}
	socks := net.JoinHostPort("127.0.0.1", strconv.Itoa(socksPort))
	transport := &http.Transport{
		Proxy:                  http.ProxyURL(&url.URL{Scheme: "socks5", Host: socks}),
		TLSClientConfig:        config,
		ForceAttemptHTTP2:      true,
		MaxResponseHeaderBytes: 64 << 10,
	}
	defer transport.CloseIdleConnections()
	client := &mediaClient{socks: socks, http: &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	items := make([]MediaItem, len(probes))
	var wg sync.WaitGroup
	for i, probe := range probes {
		wg.Go(func() {
			items[i] = probe.run(ctx, client)
			items[i].Kind = probe.kind
			if parent.Err() != nil && items[i].State != MediaOpen {
				items[i].State, items[i].Detail = MediaUnknown, "check stopped"
			}
		})
	}
	wg.Wait()
	var out []MediaPlatform
	for i, probe := range probes {
		if len(out) == 0 || out[len(out)-1].Name != probe.platform {
			out = append(out, MediaPlatform{Name: probe.platform})
		}
		last := &out[len(out)-1]
		last.Items = append(last.Items, items[i])
	}
	return out
}

func (c *mediaClient) get(ctx context.Context, target string, limit int64) (status int, body []byte, location string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return 0, nil, "", err
	}
	req.Header.Set("User-Agent", mediaUserAgent)
	req.Header.Set("Cache-Control", "no-store")
	response, err := c.http.Do(req)
	if err != nil {
		return 0, nil, "", err
	}
	defer response.Body.Close()
	body, err = io.ReadAll(io.LimitReader(response.Body, limit))
	if err == nil {
		err = ctx.Err()
	}
	return response.StatusCode, body, response.Header.Get("Location"), err
}

func judge(status int, received int64, minimum int64, redirectOpens bool, err error) MediaItem {
	item := MediaItem{State: MediaBlocked, Bytes: received}
	redirected := status >= 300 && status < 400
	switch {
	case status == 0:
		item.Detail = "no answer: " + reason(err)
	case err != nil:
		item.Detail = fmt.Sprintf("download stopped after %d KB: %s", received/1024, reason(err))
	case redirected && redirectOpens:
		item.State, item.Detail = MediaOpen, "opens and asks to sign in"
	case status < 200 || status >= 300:
		item.State, item.Detail = MediaUnknown, fmt.Sprintf("server answered HTTP %d", status)
	case received < minimum:
		item.State, item.Detail = MediaUnknown, fmt.Sprintf("only %d bytes were sent", received)
	default:
		item.State, item.Detail = MediaOpen, fmt.Sprintf("%d KB received", max(1, received/1024))
	}
	return item
}

func reason(err error) string {
	var timeout net.Error
	switch {
	case err == nil:
		return "unknown"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return "timed out"
	}
	text := err.Error()
	var wrapped *url.Error
	if errors.As(err, &wrapped) {
		text = wrapped.Err.Error()
	}
	return text
}

func fetchMedia(target string, minimum int64, redirectOpens bool) func(context.Context, *mediaClient) MediaItem {
	return func(ctx context.Context, c *mediaClient) MediaItem {
		status, body, _, err := c.get(ctx, target, mediaSample)
		return judge(status, int64(len(body)), minimum, redirectOpens, err)
	}
}

func answerFrom(target string) func(context.Context, *mediaClient) MediaItem {
	return func(ctx context.Context, c *mediaClient) MediaItem {
		status, _, _, err := c.get(ctx, target, 4096)
		if status == 0 {
			return MediaItem{State: MediaBlocked, Detail: "no answer: " + reason(err)}
		}
		return MediaItem{State: MediaOpen, Detail: "media server answers; no file was downloaded"}
	}
}

func youtubeVideo(ctx context.Context, c *mediaClient) MediaItem {
	const request = `{"videoId":"dQw4w9WgXcQ","context":{"client":{"clientName":"ANDROID_VR","clientVersion":"1.62.27","androidSdkVersion":32,"hl":"en"}}}`
	link, err := c.youtubeLink(ctx, request)
	if err != nil || link == "" {
		item := answerFrom("https://redirector.googlevideo.com/generate_204")(ctx, c)
		if item.State == MediaOpen {
			item.State, item.Detail = MediaUnknown, "video server answers, but no sample video was offered"
		}
		return item
	}
	for range 4 {
		status, body, location, err := c.get(ctx, link, mediaSample)
		if status >= 300 && status < 400 && location != "" && err == nil {
			next, parseErr := url.Parse(location)
			if parseErr != nil || next.Scheme != "https" || !strings.HasSuffix(next.Hostname(), ".googlevideo.com") {
				break
			}
			link = location
			continue
		}
		return judge(status, int64(len(body)), 128<<10, false, err)
	}
	return MediaItem{State: MediaUnknown, Detail: "video server kept redirecting"}
}

func (c *mediaClient) youtubeLink(ctx context.Context, request string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://www.youtube.com/youtubei/v1/player?prettyPrint=false", strings.NewReader(request))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	response, err := c.http.Do(req)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	var player struct {
		StreamingData struct {
			AdaptiveFormats []struct {
				URL      string `json:"url"`
				MimeType string `json:"mimeType"`
			} `json:"adaptiveFormats"`
		} `json:"streamingData"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 2<<20)).Decode(&player); err != nil {
		return "", err
	}
	for _, format := range player.StreamingData.AdaptiveFormats {
		link, err := url.Parse(format.URL)
		if err == nil && link.Scheme == "https" && strings.HasSuffix(link.Hostname(), ".googlevideo.com") && strings.HasPrefix(format.MimeType, "video/") {
			return format.URL, nil
		}
	}
	return "", nil
}

func (c *mediaClient) telegramChannel(ctx context.Context) (string, error) {
	c.once.Do(func() {
		status, body, _, err := c.get(ctx, "https://t.me/s/telegram", 2<<20)
		if err == nil && status != http.StatusOK {
			err = fmt.Errorf("HTTP %d", status)
		}
		c.channel, c.err = string(body), err
	})
	return c.channel, c.err
}

func telegramLink(page string, video bool) string {
	for _, link := range telegramFile.FindAllString(page, -1) {
		link = html.UnescapeString(link)
		if strings.Contains(strings.SplitN(link, "?", 2)[0], ".mp4") == video {
			return link
		}
	}
	return ""
}

func telegramMedia(video bool) func(context.Context, *mediaClient) MediaItem {
	return func(ctx context.Context, c *mediaClient) MediaItem {
		page, err := c.telegramChannel(ctx)
		if err != nil {
			return MediaItem{State: MediaBlocked, Detail: "channel page did not open: " + reason(err)}
		}
		link := telegramLink(page, video)
		if link == "" {
			return MediaItem{State: MediaUnknown, Detail: "no sample in the public channel"}
		}
		status, body, _, err := c.get(ctx, link, mediaSample)
		return judge(status, int64(len(body)), 1024, false, err)
	}
}

func telegramChat(ctx context.Context, c *mediaClient) MediaItem {
	results := make(chan error, len(telegramDCs))
	for _, address := range telegramDCs {
		go func() { results <- telegramHandshake(ctx, c.socks, address) }()
	}
	open := 0
	var last error
	for range telegramDCs {
		if err := <-results; err != nil {
			last = err
		} else {
			open++
		}
	}
	switch open {
	case 0:
		return MediaItem{State: MediaBlocked, Detail: "no data centre answered: " + reason(last)}
	case len(telegramDCs):
		return MediaItem{State: MediaOpen, Detail: "all data centres answer"}
	default:
		return MediaItem{State: MediaBlocked, Detail: fmt.Sprintf("only %d of %d data centres answer, so some photos and videos will not load", open, len(telegramDCs))}
	}
}

func telegramHandshake(ctx context.Context, socks, address string) error {
	conn, err := sockswire.Dial(ctx, socks, address, "443", 10*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	return requestPQ(conn)
}

func requestPQ(conn io.ReadWriter) error {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	message := make([]byte, 8, 40)
	message = binary.LittleEndian.AppendUint64(message, uint64(time.Now().Unix())<<32)
	message = binary.LittleEndian.AppendUint32(message, 20)
	message = binary.LittleEndian.AppendUint32(message, 0xbe7e8ef1)
	message = append(message, nonce...)
	if _, err := conn.Write(append([]byte{0xef, byte(len(message) / 4)}, message...)); err != nil {
		return err
	}
	reply := make([]byte, 41)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return err
	}
	if binary.LittleEndian.Uint32(reply[21:25]) != 0x05162463 || !bytes.Equal(reply[25:41], nonce) {
		return errors.New("unexpected answer")
	}
	return nil
}
