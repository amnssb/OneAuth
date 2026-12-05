package telegram

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"oneauth/internal/database"
	"oneauth/internal/identity"
	"oneauth/internal/session"
)

func TestWebhookRequiresSecretAndRedeems(t *testing.T) {
	if _, err := database.InitDB(t.TempDir() + "/tg.db"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		database.DB.Close()
		database.WriteDB.Close()
	})
	mustSet := func(k, v string) {
		t.Helper()
		if err := database.SetSetting(k, v); err != nil {
			t.Fatal(err)
		}
	}
	mustSet("telegram_enabled", "true")
	mustSet("telegram_mode", "webhook")
	mustSet("telegram_webhook_secret", "telegram-webhook-secret")
	mustSet("telegram_allow_private", "true")

	sess, err := session.DefaultManager.CreateSessionWithOptions(session.CreateSessionOptions{
		ClientID:             "c",
		RedirectURI:          "http://cb.local/cb",
		GroupID:              "10000",
		TelegramAllowPrivate: true,
		TTLSeconds:           60,
	})
	if err != nil {
		t.Fatal(err)
	}
	body := `{"update_id":7,"message":{"message_id":1,"text":"` + sess.VerifyCode + `","from":{"id":4242,"is_bot":false,"first_name":"Ada","username":"ada"},"chat":{"id":4242,"type":"private"}}}`

	denied := post(t, body, "wrong-secret-value!!")
	if denied.Code != http.StatusUnauthorized {
		t.Fatalf("bad secret got %d", denied.Code)
	}
	okResp := post(t, body, "telegram-webhook-secret")
	if okResp.Code != http.StatusOK {
		t.Fatalf("webhook %d %s", okResp.Code, okResp.Body.String())
	}
	got, ok := session.DefaultManager.GetSession(sess.SessionID)
	if !ok || got.Status != session.StatusVerified {
		t.Fatalf("not verified: %+v", got)
	}
	if got.Provider != identity.ProviderTelegram || got.UserID != "4242" {
		t.Fatalf("identity %s %s", got.Provider, got.UserID)
	}
	if got.Username != "ada" || got.DisplayName != "Ada" {
		t.Fatalf("profile %q %q", got.DisplayName, got.Username)
	}
	sub := identity.Subject(identity.Identity{Provider: got.Provider, UserID: got.UserID})
	if sub != "telegram:4242" {
		t.Fatalf("sub = %s", sub)
	}
	p := identity.ProfileFor(identity.Identity{Provider: got.Provider, UserID: got.UserID, DisplayName: got.DisplayName, Username: got.Username})
	if p.Email != "" || p.Picture != "" {
		t.Fatalf("telegram profile invented contact data: %+v", p)
	}

	// 同一个 update 重放不再次核销。
	replay := post(t, body, "telegram-webhook-secret")
	if replay.Code != http.StatusOK {
		t.Fatalf("replay %d", replay.Code)
	}
}

func TestGroupChatMustMatch(t *testing.T) {
	if _, err := database.InitDB(t.TempDir() + "/tg2.db"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		database.DB.Close()
		database.WriteDB.Close()
	})
	_ = database.SetSetting("telegram_enabled", "true")
	_ = database.SetSetting("telegram_mode", "webhook")
	_ = database.SetSetting("telegram_webhook_secret", "telegram-webhook-secret")
	_ = database.SetSetting("telegram_allow_private", "false")
	_ = database.SetSetting("telegram_chat_id", "-100200")

	sess, err := session.DefaultManager.CreateSessionWithOptions(session.CreateSessionOptions{
		ClientID:     "c",
		RedirectURI:  "http://cb.local/cb",
		GroupID:      "10000",
		TelegramChat: "-100200",
		TTLSeconds:   60,
	})
	if err != nil {
		t.Fatal(err)
	}
	other := `{"update_id":3,"message":{"text":"` + sess.VerifyCode + `","from":{"id":9,"first_name":"A"},"chat":{"id":-100999,"type":"supergroup"}}}`
	rec := post(t, other, "telegram-webhook-secret")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	got, _ := session.DefaultManager.GetSession(sess.SessionID)
	if got.Status == session.StatusVerified {
		t.Fatal("wrong telegram chat must not redeem")
	}
	good := `{"update_id":4,"message":{"text":"` + sess.VerifyCode + `","from":{"id":9,"username":"bob"},"chat":{"id":-100200,"type":"supergroup"}}}`
	rec = post(t, good, "telegram-webhook-secret")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	got, _ = session.DefaultManager.GetSession(sess.SessionID)
	if got.Status != session.StatusVerified || got.UserID != "9" {
		t.Fatalf("expected redeem, got %+v", got)
	}
}

func TestPollingConsumesUpdates(t *testing.T) {
	if _, err := database.InitDB(t.TempDir() + "/tg3.db"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		database.DB.Close()
		database.WriteDB.Close()
	})
	sess, err := session.DefaultManager.CreateSessionWithOptions(session.CreateSessionOptions{
		ClientID:             "c",
		RedirectURI:          "http://cb.local/cb",
		GroupID:              "10000",
		TelegramAllowPrivate: true,
		TTLSeconds:           60,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "/bot123:token/getUpdates") {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"ok":true,"result":[{"update_id":11,"message":{"text":"` + sess.VerifyCode + `","from":{"id":5,"first_name":"Li"},"chat":{"id":5,"type":"private"}}}]}`))
	}))
	defer srv.Close()
	old := apiBase
	apiBase = srv.URL
	t.Cleanup(func() { apiBase = old })
	_ = database.SetSetting("telegram_bot_token", "123:token")
	next, err := pollOnce(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if next != 12 {
		t.Fatalf("offset = %d", next)
	}
	got, _ := session.DefaultManager.GetSession(sess.SessionID)
	if got.Status != session.StatusVerified || got.Provider != identity.ProviderTelegram {
		t.Fatalf("poll did not redeem: %+v", got)
	}
}

func post(t *testing.T, body, secret string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, webhookPath, strings.NewReader(body))
	if secret != "" {
		req.Header.Set("X-Telegram-Bot-Api-Secret-Token", secret)
	}
	rec := httptest.NewRecorder()
	HandleWebhook(rec, req)
	return rec
}
