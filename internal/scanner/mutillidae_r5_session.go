package scanner

// MutillidaeR5Session exposes the existing verified credential login strictly
// for the bounded R5 compatibility verifier. Credentials/cookies stay in memory.
import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/YOUR_USERNAME/php-assessment/internal/mutr5"
)

type r5CountingTransport struct {
	Base     http.RoundTripper
	Requests int
}

func (t *r5CountingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.Requests >= 4 {
		return nil, errors.New("Mutillidae login budget exhausted")
	}
	t.Requests++
	return t.Base.RoundTrip(req)
}
func MutillidaeR5Session(ctx context.Context, target, user, password string, timeout time.Duration) (string, string, int, error) {
	u, err := url.Parse(target)
	if err != nil || u == nil || u.Scheme != "http" || u.Path != "/mutillidae/" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", "", 0, errors.New("exact private HTTP Mutillidae root required")
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || ip.To4() == nil || !(ip.IsPrivate() || ip.IsLoopback()) {
		return "", "", 0, errors.New("private IPv4 Mutillidae required")
	}
	if u.Port() != "" && u.Port() != "80" && u.Port() != "8080" && !ip.IsLoopback() {
		return "", "", 0, errors.New("private lab port not approved")
	}
	if timeout < time.Second || timeout > mutr5.MaxTimeout {
		return "", "", 0, errors.New("bounded timeout required")
	}
	transport := &r5CountingTransport{Base: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	client := &http.Client{Timeout: timeout, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	cookie, diag, err := mutillidaeCredentialLogin(ctx, target, client, user, password, "")
	if err != nil {
		return "", "", transport.Requests, err
	}
	if diag == nil || diag.Status == "unverified" || diag.VerifiedLevel == "" {
		return "", "", transport.Requests, errors.New("Mutillidae security state unverified")
	}
	return cookie, diag.VerifiedLevel, transport.Requests, nil
}
