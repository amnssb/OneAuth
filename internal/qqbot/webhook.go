// Package qqbot 接收 QQ 官方机器人开放平台的群消息并核销登录验证码。
// 支持两种官方接入方式，可同时打开：
//   - Webhook：开放平台把事件 POST 到 /webhook/qq，Ed25519 验签
//   - WebSocket：主动连接官方网关，Identify 后接收同一类事件
//
// 官方接口不提供 QQ 号，只提供 openid。核销身份使用 qq_official，
// 不会写成 QQ 号，也不会生成 @qq.com 邮箱。
package qqbot

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"oneauth/internal/bot"
	"oneauth/internal/database"
	"oneauth/internal/identity"
)

const (
	webhookPath = "/webhook/qq"
	maxBody     = 1 << 20
	skew        = 5 * time.Minute
	intentGroup = 1 << 25
	tokenURL    = "https://bots.qq.com/app/getAppAccessToken"
	apiHost     = "https://api.sgroup.qq.com"
	sandboxHost = "https://sandbox.api.sgroup.qq.com"
)

var mentionRE = regexp.MustCompile(`<@!?\w+>`)

// Register 挂上官方 Webhook。网关长连接由 Run 负责。
func Register(mux *http.ServeMux) {
	mux.HandleFunc("POST "+webhookPath, HandleWebhook)
}

// HandleWebhook 处理回调地址校验（op=13）和签名后的事件。
func HandleWebhook(w http.ResponseWriter, r *http.Request) {
	if !webhookEnabled() {
		http.NotFound(w, r)
		return
	}
	secret := strings.TrimSpace(database.GetSetting("qq_bot_secret", ""))
	appID := strings.TrimSpace(database.GetSetting("qq_bot_app_id", ""))
	if secret == "" || appID == "" {
		http.Error(w, "qq bot not configured", http.StatusServiceUnavailable)
		return
	}
	if !appIDMatches(r, appID) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil || len(body) == 0 || len(body) > maxBody {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	var payload struct {
		Op int             `json:"op"`
		T  string          `json:"t"`
		ID string          `json:"id"`
		D  json.RawMessage `json:"d"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if payload.Op == 13 {
		writeValidation(w, secret, payload.D)
		return
	}
	ts := strings.TrimSpace(r.Header.Get("X-Signature-Timestamp"))
	sig := strings.TrimSpace(r.Header.Get("X-Signature-Ed25519"))
	if !verifyEvent(secret, ts, body, sig) || !freshTimestamp(ts, time.Now()) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	dispatch(payload.T, payload.ID, payload.D)
	w.WriteHeader(http.StatusNoContent)
}

func webhookEnabled() bool {
	if database.GetSetting("qq_bot_enabled", "false") != "true" {
		return false
	}
	mode := strings.TrimSpace(database.GetSetting("qq_bot_mode", "webhook"))
	return mode == "" || mode == "webhook" || mode == "both"
}

func websocketEnabled() bool {
	if database.GetSetting("qq_bot_enabled", "false") != "true" {
		return false
	}
	mode := strings.TrimSpace(database.GetSetting("qq_bot_mode", "webhook"))
	return mode == "websocket" || mode == "both"
}

func appIDMatches(r *http.Request, appID string) bool {
	got := strings.TrimSpace(r.Header.Get("X-Bot-Appid"))
	if got == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(appID)) == 1
}

// writeValidation 回应开放平台的回调地址校验。plain_token 只接受短的
// 字母数字串：校验接口会用机器人密钥签名 event_ts+plain_token，若允许
// 任意正文，调用方就能拿到可当作事件签名的预言。
func writeValidation(w http.ResponseWriter, secret string, data json.RawMessage) {
	var req struct {
		PlainToken string `json:"plain_token"`
		EventTs    string `json:"event_ts"`
	}
	if err := json.Unmarshal(data, &req); err != nil || !validationInputsOK(req.PlainToken, req.EventTs) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if !freshTimestamp(req.EventTs, time.Now()) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	sig, err := signValidation(secret, req.EventTs, req.PlainToken)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"plain_token": req.PlainToken,
		"signature":   sig,
	})
}

func validationInputsOK(plain, ts string) bool {
	if len(plain) == 0 || len(plain) > 64 || len(ts) == 0 || len(ts) > 20 {
		return false
	}
	for _, c := range plain {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	for _, c := range ts {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func freshTimestamp(ts string, now time.Time) bool {
	if ts == "" {
		return false
	}
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return false
	}
	got := time.Unix(sec, 0)
	delta := now.Sub(got)
	if delta < 0 {
		delta = -delta
	}
	return delta <= skew
}

func signValidation(secret, eventTs, plainToken string) (string, error) {
	_, priv, err := ed25519Key(secret)
	if err != nil {
		return "", err
	}
	msg := eventTs + plainToken
	return hex.EncodeToString(ed25519.Sign(priv, []byte(msg))), nil
}

func verifyEvent(secret, timestamp string, body []byte, sigHex string) bool {
	if timestamp == "" || sigHex == "" {
		return false
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil || len(sig) != ed25519.SignatureSize || sig[63]&224 != 0 {
		return false
	}
	pub, _, err := ed25519Key(secret)
	if err != nil {
		return false
	}
	msg := make([]byte, 0, len(timestamp)+len(body))
	msg = append(msg, timestamp...)
	msg = append(msg, body...)
	return ed25519.Verify(pub, msg, sig)
}

func ed25519Key(secret string) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	seed := secret
	for len(seed) < ed25519.SeedSize {
		seed += seed
	}
	seed = seed[:ed25519.SeedSize]
	return ed25519.GenerateKey(bytes.NewReader([]byte(seed)))
}

func dispatch(eventName, eventID string, data json.RawMessage) {
	if !strings.EqualFold(eventName, "GROUP_AT_MESSAGE_CREATE") {
		return
	}
	var d struct {
		ID          string `json:"id"`
		Content     string `json:"content"`
		GroupID     string `json:"group_id"`
		GroupOpenID string `json:"group_openid"`
		Author      struct {
			ID           string `json:"id"`
			MemberOpenID string `json:"member_openid"`
			UserOpenID   string `json:"user_openid"`
		} `json:"author"`
	}
	if err := json.Unmarshal(data, &d); err != nil {
		return
	}
	userID := firstNonEmpty(d.Author.MemberOpenID, d.Author.UserOpenID, d.Author.ID)
	groupID := firstNonEmpty(d.GroupOpenID, d.GroupID)
	text := strings.TrimSpace(mentionRE.ReplaceAllString(d.Content, ""))
	eid := firstNonEmpty(eventID, d.ID)
	bot.TryRedeem(bot.Message{
		Provider: identity.ProviderQQOfficial,
		UserID:   userID,
		Audience: groupID,
		Text:     text,
		EventID:  eid,
	})
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// Status 给管理后台看网关是否在跑。Webhook 没有长连接，用最近一次事件表示。
func Status() map[string]any {
	return map[string]any{
		"enabled":    database.GetSetting("qq_bot_enabled", "false") == "true",
		"mode":       database.GetSetting("qq_bot_mode", "webhook"),
		"webhook":    webhookEnabled(),
		"websocket":  gatewayUp.Load(),
		"last_event": unixRFC3339(lastEvent.Load()),
	}
}

func unixRFC3339(sec int64) string {
	if sec == 0 {
		return ""
	}
	return time.Unix(sec, 0).UTC().Format(time.RFC3339)
}

var httpClient = &http.Client{Timeout: 20 * time.Second}

type tokenCache struct {
	mu     sync.Mutex
	token  string
	expire time.Time
}

var cachedToken tokenCache

func accessToken(ctx context.Context) (string, error) {
	cachedToken.mu.Lock()
	defer cachedToken.mu.Unlock()
	if cachedToken.token != "" && time.Now().Before(cachedToken.expire) {
		return cachedToken.token, nil
	}
	appID := strings.TrimSpace(database.GetSetting("qq_bot_app_id", ""))
	secret := strings.TrimSpace(database.GetSetting("qq_bot_secret", ""))
	body, _ := json.Marshal(map[string]string{"appId": appID, "clientSecret": secret})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if resp.StatusCode != http.StatusOK {
		return "", errStatus(resp.StatusCode)
	}
	var parsed struct {
		AccessToken string          `json:"access_token"`
		ExpiresIn   json.RawMessage `json:"expires_in"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil || parsed.AccessToken == "" {
		return "", errStatus(resp.StatusCode)
	}
	ttl := 7200
	if n, err := strconv.Atoi(strings.Trim(string(parsed.ExpiresIn), `"`)); err == nil && n > 120 {
		ttl = n
	}
	cachedToken.token = parsed.AccessToken
	cachedToken.expire = time.Now().Add(time.Duration(ttl-60) * time.Second)
	return cachedToken.token, nil
}

type statusError int

func (e statusError) Error() string { return "qq api status " + strconv.Itoa(int(e)) }

func errStatus(code int) error { return statusError(code) }

func apiRoot() string {
	if database.GetSetting("qq_bot_sandbox", "false") == "true" {
		return sandboxHost
	}
	return apiHost
}
