package identity

import "testing"

func TestProfileForQQ(t *testing.T) {
	p := ProfileFor(QQIdentity("10001"))
	if p.Name != "QQ用户_10001" || p.Username != "10001" {
		t.Fatalf("unexpected qq profile: %+v", p)
	}
	if p.Email != "10001@qq.com" || !p.EmailVerified || p.Picture == "" {
		t.Fatalf("unexpected qq profile: %+v", p)
	}
	if Subject(QQIdentity("10001")) != "10001" {
		t.Fatal("qq sub must stay the bare QQ number")
	}

	claims := p.Claims()
	if claims["email"] != "10001@qq.com" || claims["picture"] == nil || claims["email_verified"] != true {
		t.Fatalf("unexpected qq claims: %v", claims)
	}
}

func TestTelegramIdentityIsNotQQ(t *testing.T) {
	id := Identity{Provider: ProviderTelegram, UserID: "42", DisplayName: "Ada", Username: "ada"}
	if Subject(id) != "telegram:42" {
		t.Fatalf("subject = %s", Subject(id))
	}
	p := ProfileFor(id)
	if p.Email != "" || p.Picture != "" || p.EmailVerified {
		t.Fatalf("telegram profile must not invent email or avatar: %+v", p)
	}
	if p.Name != "Ada" || p.Username != "ada" {
		t.Fatalf("unexpected telegram profile: %+v", p)
	}
	if _, ok := p.Claims()["email"]; ok {
		t.Fatal("telegram claims must omit email")
	}
	if UserIDFromSubject(ProviderTelegram, Subject(id)) != "42" {
		t.Fatal("round trip user id")
	}
}

func TestOfficialQQOpenIDIsNotQQNumber(t *testing.T) {
	id := Identity{Provider: ProviderQQOfficial, UserID: "abcDEF_123", DisplayName: "小明"}
	if Subject(id) != "qqo:abcDEF_123" {
		t.Fatalf("subject = %s", Subject(id))
	}
	p := ProfileFor(id)
	if p.Email != "" || p.Picture != "" {
		t.Fatalf("official qq openid must not become an email or qlogo: %+v", p)
	}
	if p.Name != "小明" {
		t.Fatalf("name = %s", p.Name)
	}
}

func TestProfileForUnknownProvider(t *testing.T) {
	p := ProfileFor(Identity{Provider: "matrix", UserID: "42"})
	if p.Name != "matrix用户_42" || p.Username != "42" {
		t.Fatalf("unexpected fallback profile: %+v", p)
	}
	if p.Email != "" || p.Picture != "" || p.EmailVerified {
		t.Fatalf("fallback profile must not fabricate email/picture: %+v", p)
	}
	claims := p.Claims()
	if _, ok := claims["email"]; ok {
		t.Fatalf("fallback claims must omit email: %v", claims)
	}
	if _, ok := claims["picture"]; ok {
		t.Fatalf("fallback claims must omit picture: %v", claims)
	}
}

func TestLabel(t *testing.T) {
	if Label(ProviderQQ) != "QQ" || Label(ProviderTelegram) != "Telegram" || Label("wechat") != "wechat" {
		t.Fatal("unexpected label mapping")
	}
}

func TestCleanNameDropsMarkup(t *testing.T) {
	id := Identity{Provider: ProviderTelegram, UserID: "7", DisplayName: "<img>", Username: "ok"}
	p := ProfileFor(id)
	if p.Name != "Telegram用户" {
		t.Fatalf("markup display name must be dropped, got %q", p.Name)
	}
}
