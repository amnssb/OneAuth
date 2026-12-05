package oidc

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"oneauth/internal/database"
	"oneauth/internal/pqc"
	"oneauth/internal/session"
)

func TestAuthorizationCodeIsBoundToIssuerAndRedirect(t *testing.T) {
	tmp := t.TempDir()
	if _, err := database.InitDB(filepath.Join(tmp, "bind.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.DB.Close(); database.WriteDB.Close() })
	setupTenantClient(t, "bind_client", "bind_secret", "bind-app")

	sess, err := session.DefaultManager.CreateSessionWithOptions(session.CreateSessionOptions{
		ClientID: "bind_client", RedirectURI: "http://cb.local/cb", State: "st",
		GroupID: "777777", IssuerSlug: "bind-app", TTLSeconds: 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := session.DefaultManager.VerifyCode("qq", sess.VerifyCode, "10001", "777777"); !ok {
		t.Fatal("verify")
	}
	code, _, ok := session.DefaultManager.IssueAuthCode(sess.SessionID)
	if !ok {
		t.Fatal("issue")
	}
	post := func(path, slug, redirect string) int {
		form := url.Values{
			"grant_type": {"authorization_code"}, "code": {code},
			"redirect_uri": {redirect}, "client_id": {"bind_client"}, "client_secret": {"bind_secret"},
		}
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		if slug != "" {
			req.SetPathValue("slug", slug)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		if slug == "" {
			handleRootToken(rec, req)
		} else {
			handleTenantToken(rec, req)
		}
		return rec.Code
	}
	if code := post("/token", "", "http://cb.local/cb"); code == http.StatusOK {
		t.Fatal("tenant code must not be redeemed at the root issuer")
	}
	if code := post("/bind-app/token", "bind-app", "http://evil.example/cb"); code == http.StatusOK {
		t.Fatal("redirect_uri mismatch must not redeem the code")
	}
	if code := post("/bind-app/token", "bind-app", "http://cb.local/cb"); code != http.StatusOK {
		t.Fatalf("matching issuer and redirect must succeed, got %d", code)
	}
}

func TestRevokeRequiresClientAndOwnership(t *testing.T) {
	tmp := t.TempDir()
	if _, err := database.InitDB(filepath.Join(tmp, "rv.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.DB.Close(); database.WriteDB.Close() })
	setupTenantClient(t, "owner", "owner_secret", "own-app")
	setupTenantClient(t, "other", "other_secret", "other-app")
	if err := database.StoreRefreshToken("refresh-plain-token", "owner", "10001", "qq", "openid", "", "", "", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	call := func(id, secret, token string) int {
		form := url.Values{"token": {token}, "client_id": {id}, "client_secret": {secret}}
		req := httptest.NewRequest(http.MethodPost, "/revoke", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		handleRootRevoke(rec, req)
		return rec.Code
	}
	if call("", "", "refresh-plain-token") != http.StatusUnauthorized {
		t.Fatal("anonymous revoke must be rejected")
	}
	if call("other", "other_secret", "refresh-plain-token") != http.StatusOK {
		t.Fatal("other client revoke returns 200 without revealing the token")
	}
	row, err := database.GetRefreshToken("refresh-plain-token")
	if err != nil || row.Revoked {
		t.Fatal("other client must not be able to revoke this token")
	}
	if call("owner", "owner_secret", "refresh-plain-token") != http.StatusOK {
		t.Fatal("owner revoke")
	}
	row, err = database.GetRefreshToken("refresh-plain-token")
	if err != nil || !row.Revoked {
		t.Fatal("owner revoke must stick")
	}
}

func TestIntrospectHidesOtherClients(t *testing.T) {
	tmp := t.TempDir()
	if _, err := database.InitDB(filepath.Join(tmp, "in.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.DB.Close(); database.WriteDB.Close() })
	setupTenantClient(t, "owner2", "owner_secret2", "own2")
	setupTenantClient(t, "other2", "other_secret2", "oth2")
	if err := database.StoreRefreshToken("refresh-other", "owner2", "42", "qq", "openid", "", "", "", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"token": {"refresh-other"}, "client_id": {"other2"}, "client_secret": {"other_secret2"}}
	req := httptest.NewRequest(http.MethodPost, "/introspect", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	handleRootIntrospect(rec, req)
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["active"] != false {
		t.Fatalf("cross-client introspect must be inactive, got %#v", body)
	}
	if _, ok := body["sub"]; ok {
		t.Fatal("inactive introspect must not leak subject")
	}
}

func TestUserinfoRejectsIDToken(t *testing.T) {
	tmp := t.TempDir()
	if _, err := database.InitDB(filepath.Join(tmp, "ui.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.DB.Close(); database.WriteDB.Close() })
	setupTenantClient(t, "ui_client", "ui_secret", "ui-app")
	access, idToken := mintBoth(t, "ui_client", "ui_secret", "ui-app")
	req := httptest.NewRequest(http.MethodGet, "/ui-app/userinfo", nil)
	req.SetPathValue("slug", "ui-app")
	req.Header.Set("Authorization", "Bearer "+idToken)
	rec := httptest.NewRecorder()
	handleUserinfo(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("id_token must not work as access token, got %d", rec.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "/ui-app/userinfo", nil)
	req.SetPathValue("slug", "ui-app")
	req.Header.Set("Authorization", "Bearer "+access)
	rec = httptest.NewRecorder()
	handleUserinfo(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("access token userinfo got %d %s", rec.Code, rec.Body.String())
	}
}

func TestSessionStatusRequiresBrowserCookie(t *testing.T) {
	sess, err := session.DefaultManager.CreateSession("cookie_client", "http://cb.local/cb", "st", "", "777777", 60)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/session/status?session_id="+sess.SessionID, nil)
	rec := httptest.NewRecorder()
	handleSessionStatus(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing cookie got %d", rec.Code)
	}
	attachFlowCookie(req, sess)
	rec = httptest.NewRecorder()
	handleSessionStatus(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("with cookie got %d %s", rec.Code, rec.Body.String())
	}
}

func TestLogoutWhitelistDoesNotFallThroughToSameHost(t *testing.T) {
	tmp := t.TempDir()
	if _, err := database.InitDB(filepath.Join(tmp, "lo.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.DB.Close(); database.WriteDB.Close() })
	setupTenantClient(t, "lo_client", "lo_secret", "lo-app")
	if _, err := database.WriteDB.Exec("UPDATE oidc_clients SET post_logout_redirect_uris = ? WHERE client_id = ?", "http://app.local/bye", "lo_client"); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/lo-app/logout?post_logout_redirect_uri="+url.QueryEscape("http://example.com/admin"), nil)
	req.SetPathValue("slug", "lo-app")
	req.Host = "example.com"
	rec := httptest.NewRecorder()
	handleTenantLogout(rec, req)
	if rec.Code == http.StatusFound {
		t.Fatalf("registered whitelist must not allow other same-host URLs, location=%s", rec.Header().Get("Location"))
	}
}

func TestJWKSKeepsRS256AndPublishesMLDSA(t *testing.T) {
	tmp := t.TempDir()
	if _, err := database.InitDB(filepath.Join(tmp, "jw.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		database.DB.Close()
		database.WriteDB.Close()
		ResetTenantKeyCache()
	})
	ResetTenantKeyCache()
	setupTenantClient(t, "jw_client", "jw_secret", "jw-app")
	req := httptest.NewRequest(http.MethodGet, "/jw-app/.well-known/jwks.json", nil)
	req.SetPathValue("slug", "jw-app")
	rec := httptest.NewRecorder()
	handleTenantJWKS(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("jwks %d %s", rec.Code, rec.Body.String())
	}
	var doc struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	var sawRSA, sawPQ bool
	for _, k := range doc.Keys {
		if k["alg"] == "RS256" && k["kty"] == "RSA" {
			sawRSA = true
		}
		if k["alg"] == pqc.AlgMLDSA && k["kty"] == "AKP" {
			sawPQ = true
		}
	}
	if !sawRSA || !sawPQ {
		t.Fatalf("jwks must list RS256 and ML-DSA-65, got %#v", doc.Keys)
	}
	access, idToken := mintBoth(t, "jw_client", "jw_secret", "jw-app")
	if algOf(access) != "RS256" || algOf(idToken) != "RS256" {
		t.Fatalf("default tokens must stay RS256, access=%s id=%s", algOf(access), algOf(idToken))
	}
}

func mintBoth(t *testing.T, clientID, secret, slug string) (string, string) {
	t.Helper()
	sess, err := session.DefaultManager.CreateSessionWithOptions(session.CreateSessionOptions{
		ClientID: clientID, RedirectURI: "http://cb.local/cb", GroupID: "777777",
		IssuerSlug: slug, TTLSeconds: 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := session.DefaultManager.VerifyCode("qq", sess.VerifyCode, "10001", "777777"); !ok {
		t.Fatal("verify")
	}
	code, _, ok := session.DefaultManager.IssueAuthCode(sess.SessionID)
	if !ok {
		t.Fatal("code")
	}
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {"http://cb.local/cb"},
		"client_id": {clientID}, "client_secret": {secret},
	}
	req := httptest.NewRequest(http.MethodPost, "/"+slug+"/token", strings.NewReader(form.Encode()))
	req.SetPathValue("slug", slug)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	handleToken(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("mint %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		AccessToken string `json:"access_token"`
		IDToken     string `json:"id_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	return resp.AccessToken, resp.IDToken
}

func attachFlowCookie(req *http.Request, sess *session.AuthSession) {
	rec := httptest.NewRecorder()
	SetBrowserCookie(rec, req, sess)
	for _, c := range rec.Result().Cookies() {
		req.AddCookie(c)
	}
}

func algOf(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return ""
	}
	var hdr map[string]any
	if json.Unmarshal(raw, &hdr) != nil {
		return ""
	}
	alg, _ := hdr["alg"].(string)
	return alg
}
