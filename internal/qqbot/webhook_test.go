package qqbot

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"oneauth/internal/database"
	"oneauth/internal/identity"
	"oneauth/internal/session"
)

// 开放平台文档给出的回调校验向量。
func TestValidationVector(t *testing.T) {
	sig, err := signValidation("DG5g3B4j9X2KOErG", "1725442341", "Arq0D5A61EgUu4OxUvOp")
	if err != nil {
		t.Fatal(err)
	}
	const want = "87befc99c42c651b3aac0278e71ada338433ae26fcb24307bdc5ad38c1adc2d01bcfcadc0842edac85e85205028a1132afe09280305f13aa6909ffc2d652c706"
	if sig != want {
		t.Fatalf("signature mismatch:\n got %s\nwant %s", sig, want)
	}
}

// 事件验签和回调校验使用同一把由 Secret 派生的 Ed25519 密钥。
// 回调校验的官方示例在 TestValidationVector 里锁死；这里确认
// timestamp+body 的验签会拒绝被改过的正文。
func TestEventSignatureRoundTrip(t *testing.T) {
	secret := "naOC0ocQE3shWLAfffVLB1rhYPG7"
	body := []byte(`{"op":0,"t":"GROUP_AT_MESSAGE_CREATE","d":{}}`)
	ts := "1725442341"
	sig, err := signValidation(secret, ts, string(body))
	if err != nil {
		t.Fatal(err)
	}
	if !verifyEvent(secret, ts, body, sig) {
		t.Fatal("verify should accept a signature from the same secret")
	}
	if verifyEvent(secret, ts, append(body, ' '), sig) {
		t.Fatal("tampered body must fail")
	}
	if verifyEvent("other-secret-value-xxxx", ts, body, sig) {
		t.Fatal("other secret must fail")
	}
}

func TestWebhookValidationRejectsOracle(t *testing.T) {
	setupBot(t)
	body := `{"op":13,"d":{"plain_token":"{\"op\":0}","event_ts":"` + nowTS() + `"}}`
	rec := postWebhook(t, body, "", "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("json plain_token must be rejected, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestWebhookRedeemsOfficialIdentity(t *testing.T) {
	setupBot(t)
	sess := newOfficialSession(t, "group-openid-1")
	content := " 请核销 " + sess.VerifyCode
	event := map[string]any{
		"op": 0,
		"id": "evt-1",
		"t":  "GROUP_AT_MESSAGE_CREATE",
		"d": map[string]any{
			"id":           "msg-1",
			"content":      "<@!bot> " + content,
			"group_openid": "group-openid-1",
			"author":       map[string]string{"member_openid": "userOPENID_1"},
		},
	}
	raw, _ := json.Marshal(event)
	ts := nowTS()
	sig, err := signValidation("qq-bot-secret-value-32b", ts, string(raw))
	if err != nil {
		t.Fatal(err)
	}
	rec := postWebhook(t, string(raw), ts, sig)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("webhook status %d %s", rec.Code, rec.Body.String())
	}
	got, ok := session.DefaultManager.GetSession(sess.SessionID)
	if !ok || got.Status != session.StatusVerified {
		t.Fatalf("session not verified: %+v", got)
	}
	if got.Provider != identity.ProviderQQOfficial || got.UserID != "userOPENID_1" {
		t.Fatalf("identity = %s %s", got.Provider, got.UserID)
	}
	if identity.Subject(identity.Identity{Provider: got.Provider, UserID: got.UserID}) == got.UserID {
		t.Fatal("official subject must not be a bare openid that could be mistaken for a QQ number")
	}

	// 同一事件重放不能再次核销（码已用掉），并且签名仍要通过。
	replay := postWebhook(t, string(raw), ts, sig)
	if replay.Code != http.StatusNoContent {
		t.Fatalf("replay status %d", replay.Code)
	}

	// 错误签名拒绝。
	bad := postWebhook(t, string(raw), ts, strings.Repeat("ab", 64))
	if bad.Code != http.StatusUnauthorized {
		t.Fatalf("bad signature got %d", bad.Code)
	}
}

func TestWebhookWrongGroupDoesNotRedeem(t *testing.T) {
	setupBot(t)
	sess := newOfficialSession(t, "group-openid-1")
	event := map[string]any{
		"op": 0, "id": "evt-other", "t": "GROUP_AT_MESSAGE_CREATE",
		"d": map[string]any{
			"content": sess.VerifyCode, "group_openid": "other-group",
			"author": map[string]string{"member_openid": "userOPENID_9"},
		},
	}
	raw, _ := json.Marshal(event)
	ts := nowTS()
	sig, _ := signValidation("qq-bot-secret-value-32b", ts, string(raw))
	rec := postWebhook(t, string(raw), ts, sig)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status %d", rec.Code)
	}
	got, _ := session.DefaultManager.GetSession(sess.SessionID)
	if got.Status == session.StatusVerified {
		t.Fatal("code from another official group must not redeem")
	}
}

func setupBot(t *testing.T) {
	t.Helper()
	if _, err := database.InitDB(t.TempDir() + "/qq.db"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		database.DB.Close()
		database.WriteDB.Close()
	})
	for k, v := range map[string]string{
		"qq_bot_enabled":      "true",
		"qq_bot_mode":         "webhook",
		"qq_bot_app_id":       "11111111",
		"qq_bot_secret":       "qq-bot-secret-value-32b",
		"qq_bot_group_openid": "group-openid-1",
	} {
		if err := database.SetSetting(k, v); err != nil {
			t.Fatal(err)
		}
	}
}

func newOfficialSession(t *testing.T, group string) *session.AuthSession {
	t.Helper()
	sess, err := session.DefaultManager.CreateSessionWithOptions(session.CreateSessionOptions{
		ClientID:      "c",
		RedirectURI:   "http://cb.local/cb",
		GroupID:       "10000",
		OfficialGroup: group,
		TTLSeconds:    60,
	})
	if err != nil {
		t.Fatal(err)
	}
	return sess
}

func postWebhook(t *testing.T, body, ts, sig string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, webhookPath, strings.NewReader(body))
	req.Header.Set("X-Bot-Appid", "11111111")
	if ts != "" {
		req.Header.Set("X-Signature-Timestamp", ts)
	}
	if sig != "" {
		req.Header.Set("X-Signature-Ed25519", sig)
	}
	rec := httptest.NewRecorder()
	HandleWebhook(rec, req)
	return rec
}

func nowTS() string {
	return strconvTS(time.Now().Unix())
}

func strconvTS(sec int64) string {
	return strings.TrimSpace(strings.ReplaceAll(strings.TrimPrefix(
		strings.TrimSpace(jsonNumber(sec)), ""), " ", ""))
}

func jsonNumber(sec int64) string {
	b, _ := json.Marshal(sec)
	return string(b)
}
