package httpmask

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"math/rand"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/hiddify/rustffi"
)

var (
	userAgents = []string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1",
		"Mozilla/5.0 (Linux; Android 14; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Mobile Safari/537.36",
	}
	accepts = []string{
		"text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
		"application/json, text/plain, */*",
		"application/octet-stream",
		"*/*",
	}
	acceptLanguages = []string{
		"en-US,en;q=0.9",
		"en-GB,en;q=0.9",
		"zh-CN,zh;q=0.9,en-US;q=0.8,en;q=0.7",
		"ja-JP,ja;q=0.9,en-US;q=0.8,en;q=0.7",
		"de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7",
	}
	acceptEncodings = []string{
		"gzip, deflate, br",
		"gzip, deflate",
		"br, gzip, deflate",
	}
	paths = []string{
		"/api/v1/upload",
		"/data/sync",
		"/uploads/raw",
		"/api/report",
		"/feed/update",
		"/v2/events",
		"/v1/telemetry",
		"/session",
		"/stream",
		"/ws",
	}
	rngPool = sync.Pool{
		New: func() interface{} {
			return rand.New(rand.NewSource(time.Now().UnixNano()))
		},
	}
)

const (
	tunnelAuthHeaderKey    = "Authorization"
	tunnelAuthHeaderPrefix = "Bearer "
	tunnelAuthQueryKey     = "auth"
)

type tunnelAuth struct {
	key  [32]byte
	skew time.Duration
}

func newTunnelAuth(key string, skew time.Duration) *tunnelAuth {
	derived, ok := rustffi.HTTPMaskAuthDeriveKey(key)
	if !ok {
		return nil
	}
	if skew <= 0 {
		skew = 60 * time.Second
	}
	return &tunnelAuth{key: derived, skew: skew}
}

func (a *tunnelAuth) token(mode TunnelMode, method, path string, now time.Time) string {
	if a == nil {
		return ""
	}
	return rustffi.HTTPMaskAuthToken(a.key, string(mode), method, path, now.Unix())
}

func (a *tunnelAuth) verifyValue(val string, mode TunnelMode, method, path string, now time.Time) bool {
	if a == nil {
		return true
	}
	return rustffi.HTTPMaskAuthVerify(a.key, int64(a.skew.Seconds()), val, string(mode), method, path, now.Unix())
}

func (a *tunnelAuth) sign(mode TunnelMode, method, path string, ts int64) [16]byte {
	return rustffi.HTTPMaskAuthSign(a.key, string(mode), method, path, ts)
}

func normalizePathRoot(root string) string {
	return rustffi.HTTPMaskNormalizeRoot(root)
}

func joinPathRoot(root, path string) string {
	return rustffi.HTTPMaskJoinRoot(root, path)
}

func stripPathRoot(root, fullPath string) (string, bool) {
	return rustffi.HTTPMaskStripRoot(root, fullPath)
}

func trimPortForHost(host string) string {
	return rustffi.HTTPMaskTrimPort(host)
}

func LooksLikeHTTPRequestStart(peek4 []byte) bool {
	return rustffi.HTTPMaskLooksLikeHTTP(peek4)
}

func WriteRandomRequestHeader(w io.Writer, host string) error {
	return WriteRandomRequestHeaderWithPathRoot(w, host, "")
}

func WriteRandomRequestHeaderWithPathRoot(w io.Writer, host string, pathRoot string) error {
	hdr := rustffi.HTTPMaskRandomReqHeader(host, pathRoot)
	_, err := w.Write(hdr)
	return err
}

func ConsumeHeader(r *bufio.Reader) ([]byte, error) {
	var consumed bytes.Buffer

	line, err := r.ReadSlice('\n')
	if err != nil {
		return nil, err
	}
	consumed.Write(line)

	if !rustffi.HTTPMaskValidateReqLine(line) {
		return consumed.Bytes(), fmt.Errorf("invalid method or garbage: %s", strings.TrimSpace(string(line)))
	}

	for {
		line, err = r.ReadSlice('\n')
		if err != nil {
			return consumed.Bytes(), err
		}
		consumed.Write(line)

		n := len(line)
		if n == 2 && line[0] == '\r' && line[1] == '\n' {
			return consumed.Bytes(), nil
		}
		if n == 1 && line[0] == '\n' {
			return consumed.Bytes(), nil
		}
	}
}
