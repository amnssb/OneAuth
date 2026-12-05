package session

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"oneauth/internal/database"
	"oneauth/internal/identity"
)

type SessionStatus string

const (
	StatusPending  SessionStatus = "PENDING"
	StatusVerified SessionStatus = "VERIFIED"
	StatusConsumed SessionStatus = "CONSUMED"
)

type AuthSession struct {
	SessionID           string
	ClientID            string
	RedirectURI         string
	State               string
	Nonce               string
	Scopes              []string
	CodeChallenge       string
	CodeChallengeMethod string
	VerifyCode          string
	// GroupID 是该会话绑定的核验 QQ 群号。由发起授权的应用决定
	// （应用级 target_group_id），为空时回落到全局设置。核销时
	// 必须与消息来源群号一致，否则拒绝核销。
	GroupID    string
	IssuerSlug string
	// 设备与网络审计字段
	ClientIP      string
	UserAgent     string
	DeviceOS      string
	DeviceBrowser string
	DeviceType    string
	// 核销后的平台身份：Provider 标识来源平台（见 internal/identity），
	// UserID 为该平台内的用户标识（qq 平台下即 QQ 号，不是 OIDC sub）。
	// 核销前两者均为空。DisplayName / Username 只在有平台资料时填写。
	Provider    string
	UserID      string
	DisplayName string
	Username    string
	// BrowserSecret 绑定发起授权的浏览器。登录页、SSE 和授权码跳转
	// 必须带回对应 Cookie，单凭 URL 里的 session_id 不能领走授权码。
	BrowserSecret string
	// OfficialGroup / TelegramChat 是创建会话时冻结的其它通道受众。
	OfficialGroup        string
	TelegramChat         string
	TelegramAllowPrivate bool
	AuthTime             int64
	AuthCode             string
	Status               SessionStatus
	ExpiresAt            time.Time
	NotifyChan           chan struct{}
}

// 并发约定：session 发布到 map 之后，
//   - SessionID/ClientID/RedirectURI/State/CodeChallenge/VerifyCode/ExpiresAt/
//     NotifyChan 不可变，处理器（如 SSE）可无锁读取或等待 NotifyChan；
//   - Provider/UserID/Status/AuthCode 仅在 Manager.mu 写锁下读写，
//     处理器不得直接访问（统一走 Manager 的方法）。

type Manager struct {
	mu            sync.RWMutex
	sessions      map[string]*AuthSession
	codeIndex     map[string]*AuthSession
	authCodeIndex map[string]*AuthSession

	// 实时状态原子计数器，实现 Stats() 的 O(1) 瞬时读取，避免全表加锁扫描
	pendingCount  atomic.Int64
	verifiedCount atomic.Int64
	consumedCount atomic.Int64
	totalCount    atomic.Int64

	// 自进程启动以来的累计计数：创建过的会话总数与核销成功次数。
	// 与 sessions 的实时快照不同，它们只增不减（重启归零），供管理后台
	// 展示登录活跃度 —— 低流量部署下快照几乎恒为 0，累计值才有参考意义。
	totalCreated  atomic.Uint64
	totalVerified atomic.Uint64

	stopChan chan struct{}
}

var DefaultManager = NewManager()

func NewManager() *Manager {
	m := &Manager{
		sessions:      make(map[string]*AuthSession),
		codeIndex:     make(map[string]*AuthSession),
		authCodeIndex: make(map[string]*AuthSession),
		stopChan:      make(chan struct{}),
	}
	go m.startCleaner()
	return m
}

// Close 优雅停止后台清理协程
func (m *Manager) Close() {
	select {
	case <-m.stopChan:
	default:
		close(m.stopChan)
	}
}

const charset = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"

const (
	charsetLen    = 31        // len(charset)
	maxAcceptByte = byte(248) // 256 - 256%31：拒绝采样上限，保证到字符集的映射均匀
)

func generateRandomHex(length int) (string, error) {
	bytes := make([]byte, length)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return hex.EncodeToString(bytes), nil
}

// randomCode 一次 rand.Read 取足随机字节并映射到字符集（拒绝采样消除模偏差），
// 替代原先每个字符一次 rand.Int + big.Int 分配的写法。
func randomCode(length int) (string, error) {
	out := make([]byte, 0, length)
	for len(out) < length {
		buf := make([]byte, length)
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		for _, b := range buf {
			if b < maxAcceptByte {
				out = append(out, charset[b%charsetLen])
				if len(out) == length {
					break
				}
			}
		}
	}
	return string(out), nil
}

type CreateSessionOptions struct {
	ClientID             string
	RedirectURI          string
	State                string
	Nonce                string
	Scopes               []string
	CodeChallenge        string
	CodeChallengeMethod  string
	GroupID              string
	OfficialGroup        string
	TelegramChat         string
	TelegramAllowPrivate bool
	IssuerSlug           string
	TTLSeconds           int
	ClientIP             string
	UserAgent            string
	DeviceOS             string
	DeviceBrowser        string
	DeviceType           string
}

func (m *Manager) CreateSessionWithOptions(opts CreateSessionOptions) (*AuthSession, error) {
	sessionID, err := generateRandomHex(16)
	if err != nil {
		return nil, err
	}

	ttl := opts.TTLSeconds
	if ttl <= 0 {
		ttl = 180
	}

	browserSecret, err := randomToken(32)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.pendingCount.Load() > 5000 {
		return nil, errors.New("too many pending login sessions")
	}

	for i := 0; i < 100; i++ {
		code, err := randomCode(6)
		if err != nil {
			return nil, err
		}
		if _, exists := m.codeIndex[code]; exists {
			continue
		}

		session := &AuthSession{
			SessionID:            sessionID,
			ClientID:             opts.ClientID,
			RedirectURI:          opts.RedirectURI,
			State:                opts.State,
			Nonce:                opts.Nonce,
			Scopes:               opts.Scopes,
			CodeChallenge:        opts.CodeChallenge,
			CodeChallengeMethod:  opts.CodeChallengeMethod,
			VerifyCode:           code,
			GroupID:              opts.GroupID,
			OfficialGroup:        opts.OfficialGroup,
			TelegramChat:         opts.TelegramChat,
			TelegramAllowPrivate: opts.TelegramAllowPrivate,
			BrowserSecret:        browserSecret,
			IssuerSlug:           opts.IssuerSlug,
			ClientIP:             opts.ClientIP,
			UserAgent:            opts.UserAgent,
			DeviceOS:             opts.DeviceOS,
			DeviceBrowser:        opts.DeviceBrowser,
			DeviceType:           opts.DeviceType,
			Status:               StatusPending,
			ExpiresAt:            time.Now().Add(time.Duration(ttl) * time.Second),
			NotifyChan:           make(chan struct{}),
		}

		m.sessions[sessionID] = session
		m.codeIndex[code] = session
		m.totalCreated.Add(1)
		m.pendingCount.Add(1)
		m.totalCount.Add(1)

		return session, nil
	}
	return nil, errors.New("failed to generate unique code after 100 attempts")
}

func (m *Manager) CreateSession(clientID, redirectURI, state, challenge, groupID string, ttlSeconds int) (*AuthSession, error) {
	return m.CreateSessionWithOptions(CreateSessionOptions{
		ClientID:      clientID,
		RedirectURI:   redirectURI,
		State:         state,
		CodeChallenge: challenge,
		GroupID:       groupID,
		TTLSeconds:    ttlSeconds,
	})
}

// isNumericIdentity 判定身份标识是否为纯数字（QQ 号/群号）：
// 仅含 0-9 且长度 1~20，拒绝空串、符号、前导空白与 HTML 注入载荷。
func isNumericIdentity(s string) bool {
	if s == "" || len(s) > 20 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// RedeemRequest 是一条已经通过适配器鉴权的核销请求。
type RedeemRequest struct {
	Provider    string
	Code        string
	UserID      string
	Audience    string
	Private     bool
	DisplayName string
	Username    string
}

// VerifyCode 保留 OneBot 的调用方式：来源群必须等于会话绑定的 QQ 群。
func (m *Manager) VerifyCode(provider, code, userID, groupID string) (*AuthSession, bool) {
	if provider == "" {
		provider = identity.ProviderQQ
	}
	return m.Redeem(RedeemRequest{
		Provider: provider,
		Code:     code,
		UserID:   userID,
		Audience: groupID,
	})
}

// Redeem 按平台规则核销验证码。QQ 群、官方机器人群和 Telegram
// 会话受众互不通用，身份标识也按平台收口，避免把 openid 或
// Telegram id 写成 QQ 号。
func (m *Manager) Redeem(req RedeemRequest) (*AuthSession, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	session, exists := m.codeIndex[req.Code]
	if !exists {
		return nil, false
	}
	if time.Now().After(session.ExpiresAt) || session.Status != StatusPending {
		return nil, false
	}
	if !audienceMatches(session, req) || !identityAllowed(req) {
		return nil, false
	}

	session.Provider = req.Provider
	session.UserID = req.UserID
	session.DisplayName = cleanLabel(req.DisplayName)
	session.Username = cleanLabel(req.Username)
	session.AuthTime = time.Now().Unix()
	session.Status = StatusVerified
	m.totalVerified.Add(1)
	m.pendingCount.Add(-1)
	m.verifiedCount.Add(1)

	delete(m.codeIndex, req.Code)
	close(session.NotifyChan)

	subject := identity.Subject(identity.Identity{Provider: req.Provider, UserID: req.UserID})
	go func(s AuthSession, uid string) {
		_ = database.RecordAuditLog(
			s.SessionID,
			s.ClientID,
			uid,
			s.ClientIP,
			s.UserAgent,
			s.DeviceOS,
			s.DeviceBrowser,
			s.DeviceType,
		)
	}(*session, subject)

	return session, true
}

func audienceMatches(session *AuthSession, req RedeemRequest) bool {
	switch req.Provider {
	case identity.ProviderQQ:
		return session.GroupID != "" && req.Audience == session.GroupID
	case identity.ProviderQQOfficial:
		return session.OfficialGroup != "" && req.Audience == session.OfficialGroup
	case identity.ProviderTelegram:
		if req.Private {
			return session.TelegramAllowPrivate
		}
		return session.TelegramChat != "" && req.Audience == session.TelegramChat
	default:
		return false
	}
}

func identityAllowed(req RedeemRequest) bool {
	switch req.Provider {
	case identity.ProviderQQ:
		return isNumericIdentity(req.UserID) && isNumericIdentity(req.Audience)
	case identity.ProviderQQOfficial:
		return isOpaqueID(req.UserID) && isOpaqueID(req.Audience)
	case identity.ProviderTelegram:
		if !isNumericIdentity(req.UserID) {
			return false
		}
		if req.Private {
			return true
		}
		return isTelegramChat(req.Audience)
	default:
		return false
	}
}

func isOpaqueID(s string) bool {
	if len(s) < 4 || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func isTelegramChat(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	i := 0
	if s[0] == '-' {
		i = 1
	}
	if i >= len(s) {
		return false
	}
	for ; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func cleanLabel(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || strings.ContainsAny(s, "\r\n\t<>") {
		return ""
	}
	if utf8.RuneCountInString(s) > 64 {
		return string([]rune(s)[:64])
	}
	return s
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func (m *Manager) IssueAuthCode(sessionID string) (string, *AuthSession, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	session, exists := m.sessions[sessionID]
	if !exists {
		return "", nil, false
	}

	if session.Status != StatusVerified {
		return "", nil, false
	}

	authCode, err := generateRandomHex(24)
	if err != nil {
		return "", nil, false
	}

	session.AuthCode = authCode
	session.Status = StatusConsumed
	m.verifiedCount.Add(-1)
	m.consumedCount.Add(1)
	m.authCodeIndex[authCode] = session

	return authCode, session, true
}

// CodeUse 是兑换授权码时必须同时成立的绑定。任何一项不匹配都不消费授权码，
// 避免旁路请求把合法客户端的码烧掉；PKCE 失败则消费，阻止在线穷举 verifier。
type CodeUse struct {
	ClientID     string
	RedirectURI  string
	IssuerSlug   string
	CodeVerifier string
}

func (m *Manager) ConsumeAuthorizationCode(authCode string, use CodeUse) (*AuthSession, string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	sess, exists := m.authCodeIndex[authCode]
	if !exists || time.Now().After(sess.ExpiresAt) {
		return nil, "invalid_grant"
	}
	if sess.ClientID != use.ClientID || sess.RedirectURI != use.RedirectURI || sess.IssuerSlug != use.IssuerSlug {
		return nil, "invalid_grant"
	}
	if sess.CodeChallenge != "" {
		sum := sha256.Sum256([]byte(use.CodeVerifier))
		got := base64.RawURLEncoding.EncodeToString(sum[:])
		if use.CodeVerifier == "" || len(got) != len(sess.CodeChallenge) || subtle.ConstantTimeCompare([]byte(got), []byte(sess.CodeChallenge)) != 1 {
			delete(m.authCodeIndex, authCode)
			sess.AuthCode = ""
			return nil, "invalid_grant"
		}
	}
	delete(m.authCodeIndex, authCode)
	return sess, ""
}

func (m *Manager) GetSession(sessionID string) (*AuthSession, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	session, exists := m.sessions[sessionID]
	return session, exists
}

// SessionStats 是内存会话按状态分布的快照，供管理后台概览轮询展示。
// CreatedTotal / VerifiedTotal 是自进程启动以来的累计值（只增不减，重启
// 归零），与上面的实时快照互补：前者回答"发生了多少登录"，后者回答
// "此刻有多少人在登录途中"。
type SessionStats struct {
	Pending  int
	Verified int
	Consumed int
	Total    int

	CreatedTotal  uint64
	VerifiedTotal uint64
}

func (m *Manager) Stats() SessionStats {
	var s SessionStats
	s.CreatedTotal = m.totalCreated.Load()
	s.VerifiedTotal = m.totalVerified.Load()

	pending := int(m.pendingCount.Load())
	verified := int(m.verifiedCount.Load())
	consumed := int(m.consumedCount.Load())
	total := int(m.totalCount.Load())

	if pending < 0 {
		pending = 0
	}
	if verified < 0 {
		verified = 0
	}
	if consumed < 0 {
		consumed = 0
	}
	if total < 0 {
		total = 0
	}

	s.Pending = pending
	s.Verified = verified
	s.Consumed = consumed
	s.Total = total
	return s
}

func (m *Manager) startCleaner() {
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopChan:
			return
		case <-ticker.C:
			m.mu.Lock()
			now := time.Now()
			for id, session := range m.sessions {
				if now.After(session.ExpiresAt) {
					switch session.Status {
					case StatusPending:
						m.pendingCount.Add(-1)
					case StatusVerified:
						m.verifiedCount.Add(-1)
					case StatusConsumed:
						m.consumedCount.Add(-1)
					}
					m.totalCount.Add(-1)

					delete(m.sessions, id)
					if session.VerifyCode != "" {
						delete(m.codeIndex, session.VerifyCode)
					}
					if session.AuthCode != "" {
						delete(m.authCodeIndex, session.AuthCode)
					}
				}
			}
			m.mu.Unlock()
		}
	}
}

// SaveStateToDB 将内存中当前活跃且未过期的会话快照持久化到数据库，
// 供版本更新或平滑热重启后恢复，实现业务会话零丢失（无感热更）。
func (m *Manager) SaveStateToDB() error {
	if database.WriteDB == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	now := time.Now()
	tx, err := database.WriteDB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.Exec("DELETE FROM transient_sessions_backup"); err != nil {
		return err
	}

	stmt, err := tx.Prepare(`
		INSERT INTO transient_sessions_backup 
		(session_id, client_id, redirect_uri, state, code_challenge, verify_code, group_id, provider, user_id, auth_code, status, expires_at, nonce, scopes, code_challenge_method, issuer_slug, auth_time, browser_secret, official_group, telegram_chat, telegram_allow_private, display_name, username)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	count := 0
	for _, sess := range m.sessions {
		if now.Before(sess.ExpiresAt) {
			scopesStr := strings.Join(sess.Scopes, " ")
			allowPrivate := "false"
			if sess.TelegramAllowPrivate {
				allowPrivate = "true"
			}
			_, err := stmt.Exec(
				sess.SessionID, sess.ClientID, sess.RedirectURI, sess.State,
				sess.CodeChallenge, sess.VerifyCode, sess.GroupID,
				sess.Provider, sess.UserID, sess.AuthCode,
				string(sess.Status), sess.ExpiresAt,
				sess.Nonce, scopesStr, sess.CodeChallengeMethod, sess.IssuerSlug, sess.AuthTime,
				sess.BrowserSecret, sess.OfficialGroup, sess.TelegramChat, allowPrivate,
				sess.DisplayName, sess.Username,
			)
			if err != nil {
				log.Printf("[无感更新] 会话备份写入异常，回滚事务: %v", err)
				return err
			}
			count++
		}
	}

	if err := tx.Commit(); err != nil {
		return err
	}
	log.Printf("[无感更新] 已持久化 %d 条活跃会话用于平滑重启恢复", count)
	return nil
}

// RestoreStateFromDB 在系统启动时从数据库恢复未过期的瞬态会话，实现跨更新会话无感接力。
func (m *Manager) RestoreStateFromDB() (int, error) {
	if database.DB == nil {
		return 0, nil
	}
	rows, err := database.DB.Query(`
		SELECT session_id, client_id, redirect_uri, state, code_challenge, verify_code, 
		       group_id, provider, user_id, auth_code, status, expires_at,
		       COALESCE(nonce, ''), COALESCE(scopes, ''), COALESCE(code_challenge_method, ''),
		       COALESCE(issuer_slug, ''), COALESCE(auth_time, 0),
		       COALESCE(browser_secret, ''), COALESCE(official_group, ''),
		       COALESCE(telegram_chat, ''), COALESCE(telegram_allow_private, ''),
		       COALESCE(display_name, ''), COALESCE(username, '')
		FROM transient_sessions_backup
		WHERE expires_at > CURRENT_TIMESTAMP
	`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	m.mu.Lock()
	defer m.mu.Unlock()

	restored := 0
	for rows.Next() {
		var s AuthSession
		var statusStr string
		var expiresAt time.Time
		var nonce, scopesStr, method, slug, allowPrivate string
		var authTime int64
		if err := rows.Scan(
			&s.SessionID, &s.ClientID, &s.RedirectURI, &s.State,
			&s.CodeChallenge, &s.VerifyCode, &s.GroupID,
			&s.Provider, &s.UserID, &s.AuthCode,
			&statusStr, &expiresAt,
			&nonce, &scopesStr, &method, &slug, &authTime,
			&s.BrowserSecret, &s.OfficialGroup, &s.TelegramChat, &allowPrivate,
			&s.DisplayName, &s.Username,
		); err != nil {
			continue
		}
		s.TelegramAllowPrivate = allowPrivate == "true"

		s.Status = SessionStatus(statusStr)
		s.ExpiresAt = expiresAt
		s.Nonce = nonce
		if scopesStr != "" {
			s.Scopes = strings.Fields(scopesStr)
		}
		s.CodeChallengeMethod = method
		s.IssuerSlug = slug
		s.AuthTime = authTime
		s.NotifyChan = make(chan struct{})
		if s.Status == StatusVerified {
			close(s.NotifyChan)
		}

		m.sessions[s.SessionID] = &s
		if s.VerifyCode != "" && s.Status == StatusPending {
			m.codeIndex[s.VerifyCode] = &s
		}
		if s.AuthCode != "" && s.Status == StatusConsumed {
			m.authCodeIndex[s.AuthCode] = &s
		}

		switch s.Status {
		case StatusPending:
			m.pendingCount.Add(1)
		case StatusVerified:
			m.verifiedCount.Add(1)
		case StatusConsumed:
			m.consumedCount.Add(1)
		}
		m.totalCount.Add(1)

		restored++
	}
	if err := rows.Err(); err != nil {
		log.Printf("[无感更新] 恢复会话遍历异常: %v", err)
	}

	if restored > 0 {
		log.Printf("[无感更新] 已从备份成功恢复 %d 条活跃会话状态", restored)
	}
	go func() {
		if database.WriteDB != nil {
			_, _ = database.WriteDB.Exec("DELETE FROM transient_sessions_backup WHERE expires_at <= CURRENT_TIMESTAMP")
		}
	}()
	return restored, nil
}
