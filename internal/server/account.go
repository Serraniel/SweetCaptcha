package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"log/slog"
	"time"

	"github.com/Serraniel/SweetCaptcha/internal/config"
)

// maxAccountKey bounds the account key a site may send to siteverify.
const maxAccountKey = 256

// accountCounts are the verifications for one account key in the current
// 10-minute and 1-hour windows, this one included.
type accountCounts struct {
	TenMinutes int64 `json:"10m"`
	Hour       int64 `json:"1h"`
}

// countAccount counts a verification for an account key the site sent. Only a
// keyed hash of the key is stored, per site and with a short expiry, so the
// counters reveal nothing about accounts. Sites should send a keyed hash of
// the user name rather than the name itself. A store failure returns nil, and
// verification goes on without counts.
func (s *Server) countAccount(ctx context.Context, site *config.Site, account string) *accountCounts {
	m := hmac.New(sha256.New, s.ring.Derive("account", site.SiteKey))
	m.Write([]byte(account))
	id := base64.RawURLEncoding.EncodeToString(m.Sum(nil)[:16])
	short, err := s.store.Incr(ctx, "acm:"+id, 1, 10*time.Minute)
	if err != nil {
		slog.Warn("account counter unavailable", "error", err)
		return nil
	}
	long, err := s.store.Incr(ctx, "ach:"+id, 1, time.Hour)
	if err != nil {
		slog.Warn("account counter unavailable", "error", err)
		return nil
	}
	return &accountCounts{TenMinutes: short, Hour: long}
}
