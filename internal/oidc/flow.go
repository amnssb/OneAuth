package oidc

import (
	"crypto/subtle"
	"net/http"
	"sync"
	"time"

	"oneauth/internal/session"
)

const flowCookiePrefix = "oa_"

// SetBrowserCookie 把这次授权绑定到发起它的浏览器。
func SetBrowserCookie(w http.ResponseWriter, r *http.Request, sess *session.AuthSession) {
	if sess == nil || len(sess.SessionID) < 16 || sess.BrowserSecret == "" {
		return
	}
	ttl := int(time.Until(sess.ExpiresAt).Seconds())
	if ttl < 1 {
		ttl = 1
	}
	http.SetCookie(w, &http.Cookie{
		Name:     flowCookiePrefix + sess.SessionID[:16],
		Value:    sess.BrowserSecret,
		Path:     "/",
		MaxAge:   ttl,
		HttpOnly: true,
		Secure:   requestIsHTTPS(r),
		SameSite: http.SameSiteLaxMode,
	})
}

// BrowserOK 要求请求带上授权时种下的 Cookie。session_id 出现在登录 URL
// 里，不能单独当作领取授权码的凭据。
func BrowserOK(r *http.Request, sess *session.AuthSession) bool {
	if r == nil || sess == nil || len(sess.SessionID) < 16 || sess.BrowserSecret == "" {
		return false
	}
	c, err := r.Cookie(flowCookiePrefix + sess.SessionID[:16])
	if err != nil || len(c.Value) != len(sess.BrowserSecret) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(c.Value), []byte(sess.BrowserSecret)) == 1
}

func requestIsHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if r.Header.Get("X-Forwarded-Proto") != "https" {
		return false
	}
	return isTrustedProxy(r.RemoteAddr)
}

const (
	authorizePerMinute = 120
	tokenPerMinute     = 300
)

var (
	rateMu   sync.Mutex
	rateHits = map[string][]time.Time{}
)

func allowRate(key string, max int) bool {
	now := time.Now()
	rateMu.Lock()
	defer rateMu.Unlock()
	if len(rateHits) > 10000 {
		for k, stamps := range rateHits {
			if len(stamps) == 0 || now.Sub(stamps[len(stamps)-1]) > time.Minute {
				delete(rateHits, k)
			}
		}
	}
	stamps := rateHits[key]
	fresh := stamps[:0]
	for _, t := range stamps {
		if now.Sub(t) < time.Minute {
			fresh = append(fresh, t)
		}
	}
	if len(fresh) >= max {
		rateHits[key] = fresh
		return false
	}
	rateHits[key] = append(fresh, now)
	return true
}

func allowAuthorize(ip string) bool { return allowRate("az:"+ip, authorizePerMinute) }
func allowToken(ip string) bool     { return allowRate("tk:"+ip, tokenPerMinute) }
