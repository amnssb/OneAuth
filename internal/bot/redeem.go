// Package bot 是各即时通讯适配器共用的验证码核销入口。
// OneBot、官方 QQ 机器人和 Telegram 都把文本交到这里，由会话状态机
// 按平台规则原子核销。新增平台时实现自己的收消息方式，然后调用 TryRedeem。
package bot

import (
	"log"
	"regexp"
	"strings"
	"sync"
	"time"

	"oneauth/internal/database"
	"oneauth/internal/identity"
	"oneauth/internal/session"
)

var (
	codeExact  = regexp.MustCompile(`^[2-9A-HJ-NP-Z]{6}$`)
	codeSearch = regexp.MustCompile(`[2-9A-HJ-NP-Z]{6}`)
)

// Message 是适配器归一化后的一条入站消息。
type Message struct {
	Provider    string
	UserID      string
	DisplayName string
	Username    string
	Audience    string
	Private     bool
	Text        string
	EventID     string
}

// ExtractCode 从一条消息里取出最后出现的 6 位验证码。整句就是验证码时
// 直接采用；否则取最后一处匹配，和 OneBot 路径的行为一致。
func ExtractCode(text string) string {
	text = strings.ToUpper(strings.TrimSpace(text))
	if text == "" {
		return ""
	}
	if codeExact.MatchString(text) {
		return text
	}
	found := codeSearch.FindAllString(text, -1)
	if len(found) == 0 {
		return ""
	}
	return found[len(found)-1]
}

// TryRedeem 做重放去重、频率限制，然后把验证码交给会话状态机。
// 返回 true 表示这条消息核销了一个登录会话。
func TryRedeem(msg Message) bool {
	if msg.EventID != "" && !remember(msg.Provider, msg.EventID) {
		log.Printf("[bot] 丢弃重放事件 provider=%s event=%s", msg.Provider, msg.EventID)
		return false
	}
	code := ExtractCode(msg.Text)
	if code == "" {
		return false
	}
	if !allow(msg.Provider, msg.Audience, msg.UserID) {
		log.Printf("[bot] 验证码尝试超频 provider=%s audience=%s user=%s", msg.Provider, msg.Audience, msg.UserID)
		return false
	}
	sess, ok := session.DefaultManager.Redeem(session.RedeemRequest{
		Provider:    msg.Provider,
		Code:        code,
		UserID:      msg.UserID,
		Audience:    msg.Audience,
		Private:     msg.Private,
		DisplayName: msg.DisplayName,
		Username:    msg.Username,
	})
	if ok {
		log.Printf("[bot] 验证码 %s 已核销 → %s %s session=%s", code, identity.Label(msg.Provider), msg.UserID, sess.SessionID)
	}
	return ok
}

// ChannelBinding 是创建登录会话时冻结的各通道受众，避免核销途中改配置
// 把验证码扩到别的群。
type ChannelBinding struct {
	OfficialGroup        string
	TelegramChat         string
	TelegramAllowPrivate bool
}

// CurrentBinding 读取当前已启用通道的受众。未启用的通道留空，核销会被拒绝。
func CurrentBinding() ChannelBinding {
	var b ChannelBinding
	if database.GetSetting("qq_bot_enabled", "false") == "true" {
		b.OfficialGroup = strings.TrimSpace(database.GetSetting("qq_bot_group_openid", ""))
	}
	if database.GetSetting("telegram_enabled", "false") == "true" {
		b.TelegramChat = strings.TrimSpace(database.GetSetting("telegram_chat_id", ""))
		b.TelegramAllowPrivate = database.GetSetting("telegram_allow_private", "true") != "false"
	}
	return b
}

// Hint 是登录页上的一条发送说明。
type Hint struct {
	Title  string
	Detail string
}

// LoginHints 根据这次会话实际能核销的通道生成说明，不展示未配置的通道。
func LoginHints(qqGroup, officialGroup, telegramChat string, telegramPrivate bool, telegramUsername string) []Hint {
	var hints []Hint
	if qqGroup != "" {
		hints = append(hints, Hint{
			Title:  "QQ 群（OneBot）",
			Detail: "在群 " + qqGroup + " 发送这 6 位验证码。",
		})
	}
	if officialGroup != "" {
		hints = append(hints, Hint{
			Title:  "QQ 官方机器人",
			Detail: "在已绑定的官方机器人群里 @机器人 并发送验证码。身份是机器人 openid，不是 QQ 号。",
		})
	}
	if telegramPrivate || telegramChat != "" {
		who := "已配置的 Telegram 机器人"
		if telegramUsername != "" {
			who = "@" + strings.TrimPrefix(telegramUsername, "@")
		}
		detail := "把验证码私聊发给 " + who
		if telegramChat != "" {
			detail += "，或发到已绑定的群"
		}
		detail += "。"
		hints = append(hints, Hint{Title: "Telegram", Detail: detail})
	}
	if len(hints) == 0 {
		hints = append(hints, Hint{Title: "验证码", Detail: "请按管理员配置的渠道发送这 6 位验证码。"})
	}
	return hints
}

const (
	attemptWindow = time.Minute
	maxAudience   = 60
	maxUser       = 20
	maxKeys       = 8192
	replayTTL     = 10 * time.Minute
	replayCap     = 4096
)

var (
	limitMu    sync.Mutex
	attempts   = map[string][]time.Time{}
	replayMu   sync.Mutex
	replaySeen = map[string]time.Time{}
)

func allow(provider, audience, userID string) bool {
	now := time.Now()
	limitMu.Lock()
	defer limitMu.Unlock()
	if len(attempts) > maxKeys {
		for k, stamps := range attempts {
			if len(stamps) == 0 || now.Sub(stamps[len(stamps)-1]) >= attemptWindow {
				delete(attempts, k)
			}
		}
	}
	return bump("a:"+provider+":"+audience, maxAudience, now) && bump("u:"+provider+":"+userID, maxUser, now)
}

func bump(key string, max int, now time.Time) bool {
	stamps := attempts[key]
	fresh := stamps[:0]
	for _, t := range stamps {
		if now.Sub(t) < attemptWindow {
			fresh = append(fresh, t)
		}
	}
	if len(fresh) >= max {
		attempts[key] = fresh
		return false
	}
	attempts[key] = append(fresh, now)
	return true
}

// remember 第一次见到事件 id 时返回 true。空 id 由调用方跳过。
func remember(provider, eventID string) bool {
	key := provider + ":" + eventID
	now := time.Now()
	replayMu.Lock()
	defer replayMu.Unlock()
	if len(replaySeen) > replayCap {
		for k, ts := range replaySeen {
			if now.Sub(ts) > replayTTL {
				delete(replaySeen, k)
			}
		}
	}
	if ts, ok := replaySeen[key]; ok && now.Sub(ts) < replayTTL {
		return false
	}
	replaySeen[key] = now
	return true
}
