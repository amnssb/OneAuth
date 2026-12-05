// Package telegram 用 Telegram Bot API 接收验证码。支持长轮询和
// Webhook（X-Telegram-Bot-Api-Secret-Token）。用户身份是 Telegram id，
// sub 为 telegram:<id>，不编造邮箱，也不当成 QQ 号。
package telegram

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"oneauth/internal/bot"
	"oneauth/internal/database"
	"oneauth/internal/identity"
)

const webhookPath = "/webhook/telegram"

// apiBase 可在测试里换成 httptest 服务器。
var apiBase = "https://api.telegram.org"

var (
	lastEvent atomic.Int64
	polling   atomic.Bool
)

// Register 挂上 Webhook。长轮询由 Run 负责。
func Register(mux *http.ServeMux) {
	mux.HandleFunc("POST "+webhookPath, HandleWebhook)
}

// HandleWebhook 只接受带正确密钥头的更新。未配置密钥时拒绝，
// 避免把这个 URL 变成无需认证的核销入口。
func HandleWebhook(w http.ResponseWriter, r *http.Request) {
	if !webhookEnabled() {
		http.NotFound(w, r)
		return
	}
	secret := strings.TrimSpace(database.GetSetting("telegram_webhook_secret", ""))
	if len(secret) < 16 {
		http.Error(w, "webhook secret not configured", http.StatusServiceUnavailable)
		return
	}
	got := r.Header.Get("X-Telegram-Bot-Api-Secret-Token")
	if subtle.ConstantTimeCompare([]byte(got), []byte(secret)) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20+1))
	if err != nil || len(body) == 0 || len(body) > 1<<20 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var update update
	if err := json.Unmarshal(body, &update); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	handleUpdate(update)
	w.WriteHeader(http.StatusOK)
}

func webhookEnabled() bool {
	if database.GetSetting("telegram_enabled", "false") != "true" {
		return false
	}
	mode := strings.TrimSpace(database.GetSetting("telegram_mode", "polling"))
	return mode == "webhook"
}

func pollingEnabled() bool {
	if database.GetSetting("telegram_enabled", "false") != "true" {
		return false
	}
	token := strings.TrimSpace(database.GetSetting("telegram_bot_token", ""))
	if token == "" {
		return false
	}
	mode := strings.TrimSpace(database.GetSetting("telegram_mode", "polling"))
	return mode == "" || mode == "polling"
}

// Run 在轮询模式下调用 getUpdates。Webhook 模式不占这条循环。
func Run(ctx context.Context) {
	var offset int64
	for {
		if ctx.Err() != nil {
			return
		}
		if !pollingEnabled() {
			polling.Store(false)
			if !sleep(ctx, 2*time.Second) {
				return
			}
			continue
		}
		polling.Store(true)
		next, err := pollOnce(ctx, offset)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Printf("[telegram] getUpdates 失败: %v", err)
			if !sleep(ctx, 3*time.Second) {
				return
			}
			continue
		}
		if next > offset {
			offset = next
		}
	}
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

type update struct {
	UpdateID int64    `json:"update_id"`
	Message  *message `json:"message"`
}

type message struct {
	Text string `json:"text"`
	From *user  `json:"from"`
	Chat chat   `json:"chat"`
}

type user struct {
	ID        int64  `json:"id"`
	IsBot     bool   `json:"is_bot"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name"`
	Username  string `json:"username"`
}

type chat struct {
	ID   int64  `json:"id"`
	Type string `json:"type"`
}

func pollOnce(ctx context.Context, offset int64) (int64, error) {
	token := strings.TrimSpace(database.GetSetting("telegram_bot_token", ""))
	endpoint := apiBase + "/bot" + token + "/getUpdates"
	payload := map[string]any{
		"timeout":         25,
		"offset":          offset,
		"allowed_updates": []string{"message"},
	}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return offset, err
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 35 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return offset, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return offset, errStatus(resp.StatusCode)
	}
	var parsed struct {
		OK     bool     `json:"ok"`
		Result []update `json:"result"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil || !parsed.OK {
		return offset, errStatus(resp.StatusCode)
	}
	next := offset
	for _, u := range parsed.Result {
		handleUpdate(u)
		if u.UpdateID+1 > next {
			next = u.UpdateID + 1
		}
	}
	return next, nil
}

type statusError int

func (e statusError) Error() string { return "telegram api status " + strconv.Itoa(int(e)) }
func errStatus(code int) error      { return statusError(code) }

func handleUpdate(u update) {
	if u.Message == nil || u.Message.From == nil || u.Message.From.IsBot {
		return
	}
	if u.Message.From.ID <= 0 {
		return
	}
	lastEvent.Store(time.Now().Unix())
	private := u.Message.Chat.Type == "private"
	audience := strconv.FormatInt(u.Message.Chat.ID, 10)
	name := strings.TrimSpace(u.Message.From.FirstName + " " + u.Message.From.LastName)
	bot.TryRedeem(bot.Message{
		Provider:    identity.ProviderTelegram,
		UserID:      strconv.FormatInt(u.Message.From.ID, 10),
		DisplayName: name,
		Username:    u.Message.From.Username,
		Audience:    audience,
		Private:     private,
		Text:        u.Message.Text,
		EventID:     strconv.FormatInt(u.UpdateID, 10),
	})
}

// Status 供管理后台展示。
func Status() map[string]any {
	return map[string]any{
		"enabled":    database.GetSetting("telegram_enabled", "false") == "true",
		"mode":       database.GetSetting("telegram_mode", "polling"),
		"polling":    polling.Load(),
		"last_event": unixRFC3339(lastEvent.Load()),
	}
}

func unixRFC3339(sec int64) string {
	if sec == 0 {
		return ""
	}
	return time.Unix(sec, 0).UTC().Format(time.RFC3339)
}
