package identity

import (
	"strings"
	"unicode/utf8"
)

// Provider 是身份来源平台的标识。
//
// sub 的稳定语义：
//   - qq：纯 QQ 号（已接入的 Gitea / Nextcloud / Grafana 依赖这一点）
//   - qq_official：官方机器人只能拿到 openid，不能拿到 QQ 号，sub 为 qqo:<openid>
//   - telegram：Telegram 用户 id 不是 QQ 号，sub 为 telegram:<id>，并且不编造邮箱
type Identity struct {
	Provider    string
	UserID      string
	DisplayName string
	Username    string
}

const (
	ProviderQQ         = "qq"
	ProviderQQOfficial = "qq_official"
	ProviderTelegram   = "telegram"
)

// QQIdentity 构造 QQ 平台身份；UserID 即 QQ 号。
func QQIdentity(userID string) Identity { return Identity{Provider: ProviderQQ, UserID: userID} }

// Subject 返回写入 id_token / access_token 的 sub。QQ 号保持裸数字；
// 其它平台加稳定前缀，避免和 QQ 号撞车。
func Subject(id Identity) string {
	switch id.Provider {
	case ProviderQQ, "":
		return id.UserID
	case ProviderTelegram:
		return "telegram:" + id.UserID
	case ProviderQQOfficial:
		return "qqo:" + id.UserID
	default:
		return id.Provider + ":" + id.UserID
	}
}

// UserIDFromSubject 从 sub 还原平台内用户 id，供 /userinfo 重建资料。
func UserIDFromSubject(provider, sub string) string {
	switch provider {
	case ProviderTelegram:
		return strings.TrimPrefix(sub, "telegram:")
	case ProviderQQOfficial:
		return strings.TrimPrefix(sub, "qqo:")
	default:
		return sub
	}
}

// Label 返回平台在登录页等界面的展示名。
func Label(provider string) string {
	switch provider {
	case ProviderQQ:
		return "QQ"
	case ProviderQQOfficial:
		return "QQ（官方机器人）"
	case ProviderTelegram:
		return "Telegram"
	default:
		if provider == "" {
			return "QQ"
		}
		return provider
	}
}

// Profile 是一个身份在 OIDC 端点（id_token claims 与 /userinfo）中的展示
// 资料。Email 为空表示该平台不提供邮箱语义，接入方应按需降级展示。
type Profile struct {
	Name          string
	Username      string
	Email         string
	EmailVerified bool
	Picture       string
}

func (p Profile) Claims() map[string]any {
	claims := map[string]any{
		"name":               p.Name,
		"preferred_username": p.Username,
		"email_verified":     p.EmailVerified,
	}
	if p.Email != "" {
		claims["email"] = p.Email
	}
	if p.Picture != "" {
		claims["picture"] = p.Picture
	}
	return claims
}

// ProfileFor 返回身份对应的资料规则。QQ 保持 {qq}@qq.com 与 qlogo；
// 官方机器人 openid 和 Telegram 用户都不编造邮箱或 QQ 头像。
func ProfileFor(id Identity) Profile {
	switch id.Provider {
	case ProviderQQ:
		return Profile{
			Name:          "QQ用户_" + id.UserID,
			Username:      id.UserID,
			Email:         id.UserID + "@qq.com",
			EmailVerified: true,
			Picture:       "https://q1.qlogo.cn/g?b=qq&nk=" + id.UserID + "&s=640",
		}
	case ProviderQQOfficial:
		name := cleanName(id.DisplayName)
		if name == "" {
			name = "QQ用户"
		}
		username := cleanName(id.Username)
		if username == "" {
			username = id.UserID
		}
		return Profile{Name: name, Username: username}
	case ProviderTelegram:
		name := cleanName(id.DisplayName)
		if name == "" {
			name = "Telegram用户"
		}
		username := cleanName(id.Username)
		if username == "" {
			username = id.UserID
		}
		return Profile{Name: name, Username: username}
	default:
		return Profile{
			Name:     Label(id.Provider) + "用户_" + id.UserID,
			Username: id.UserID,
		}
	}
}

func cleanName(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || strings.ContainsAny(s, "\r\n\t<>") {
		return ""
	}
	if utf8.RuneCountInString(s) > 64 {
		r := []rune(s)
		s = string(r[:64])
	}
	return s
}
