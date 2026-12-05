package qqbot

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

var (
	gatewayUp atomic.Bool
	lastEvent atomic.Int64
)

// Run 在 websocket 模式开启时保持一条到官方网关的连接，断线后退避重连。
func Run(ctx context.Context) {
	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		if !websocketEnabled() {
			gatewayUp.Store(false)
			if !sleep(ctx, 2*time.Second) {
				return
			}
			continue
		}
		err := runOnce(ctx)
		gatewayUp.Store(false)
		if err != nil && ctx.Err() == nil {
			log.Printf("[qqbot] 网关断开，%s 后重连: %v", backoff, err)
		}
		if !sleep(ctx, backoff) {
			return
		}
		if backoff < 30*time.Second {
			backoff *= 2
		}
		if err == nil {
			backoff = time.Second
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

func runOnce(ctx context.Context) error {
	token, err := accessToken(ctx)
	if err != nil {
		return err
	}
	url, err := gatewayURL(ctx, token)
	if err != nil {
		return err
	}
	dialer := websocket.Dialer{HandshakeTimeout: 15 * time.Second}
	conn, _, err := dialer.DialContext(ctx, url, http.Header{})
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetReadLimit(maxBody)

	_, helloRaw, err := conn.ReadMessage()
	if err != nil {
		return err
	}
	interval := parseHeartbeat(helloRaw)
	writeMu := &sync.Mutex{}
	write := func(v any) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return conn.WriteJSON(v)
	}
	if err := write(map[string]any{
		"op": 2,
		"d": map[string]any{
			"token":   "QQBot " + token,
			"intents": intentGroup,
			"shard":   []int{0, 1},
			"properties": map[string]string{
				"$os": "linux", "$language": "go", "$sdk": "oneauth",
			},
		},
	}); err != nil {
		return err
	}
	gatewayUp.Store(true)
	log.Printf("[qqbot] 官方网关已连接")

	hbCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go heartbeat(hbCtx, write, interval)

	var seq int64
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		_, raw, err := conn.ReadMessage()
		if err != nil {
			return err
		}
		var env struct {
			Op int             `json:"op"`
			S  *int64          `json:"s"`
			T  string          `json:"t"`
			ID string          `json:"id"`
			D  json.RawMessage `json:"d"`
		}
		if err := json.Unmarshal(raw, &env); err != nil {
			continue
		}
		if env.S != nil {
			seq = *env.S
			_ = seq
		}
		switch env.Op {
		case 0:
			lastEvent.Store(time.Now().Unix())
			dispatch(env.T, env.ID, env.D)
		case 7, 9:
			return errStatus(env.Op)
		case 11:
			// heartbeat ack
		}
	}
}

func parseHeartbeat(raw []byte) time.Duration {
	var env struct {
		D struct {
			HeartbeatInterval int64 `json:"heartbeat_interval"`
		} `json:"d"`
	}
	_ = json.Unmarshal(raw, &env)
	if env.D.HeartbeatInterval < 1000 {
		return 30 * time.Second
	}
	return time.Duration(env.D.HeartbeatInterval) * time.Millisecond
}

func heartbeat(ctx context.Context, write func(any) error, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = write(map[string]any{"op": 1, "d": nil})
		}
	}
}

func gatewayURL(ctx context.Context, token string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiRoot()+"/gateway/bot", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "QQBot "+token)
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var parsed struct {
		URL string `json:"url"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return "", err
	}
	if parsed.URL == "" {
		return "", errStatus(resp.StatusCode)
	}
	return parsed.URL, nil
}
