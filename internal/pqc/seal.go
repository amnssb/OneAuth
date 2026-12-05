// Package pqc 使用经过公开审查的后量子算法保护静态机密，并提供
// ML-DSA-65 签名密钥材料。不发明算法：
//   - 混合 KEM 使用 Cloudflare CIRCL 的 X-Wing（ML-KEM-768 + X25519）
//   - 对称层使用 AES-256-GCM，密钥直接取 X-Wing 的 32 字节共享秘密
//   - 签名使用 CIRCL 的 ML-DSA-65（FIPS 204）
//
// 长期 X-Wing 私钥只用 ONEAUTH_KEK（或独立的密钥文件）做 AES-256-GCM
// 封装后落盘，不写进 SQLite。只拿到数据库备份时解不开机器人令牌和
// 签名私钥；X25519 在未来被量子计算机攻破时，ML-KEM 仍然保护这些封装。
package pqc

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/xwing"
)

const (
	blobPrefix = "xwing1:"
	kekSize    = 32
)

var (
	mu      sync.RWMutex
	priv    kem.PrivateKey
	pub     kem.PublicKey
	enabled bool
)

// Init 准备 X-Wing 长期密钥。kekPath 是经典密钥封装密钥的文件路径；
// 环境变量 ONEAUTH_KEK（32 字节的 base64 或 base64url）优先于该文件，
// 这样数据库卷和密钥可以分开备份。
func Init(kekPath string) error {
	kek, err := loadOrCreateKEK(kekPath)
	if err != nil {
		return err
	}
	sk, err := loadOrCreatePrivate(filepath.Join(filepath.Dir(kekPath), "oneauth_xwing.sk"), kek)
	if err != nil {
		return err
	}
	mu.Lock()
	priv = sk
	pub = sk.Public()
	enabled = true
	mu.Unlock()
	return nil
}

// Enabled 报告静态机密保护是否已经可用。
func Enabled() bool {
	mu.RLock()
	defer mu.RUnlock()
	return enabled
}

// Seal 把明文封装成可入库的字符串。未初始化时原样返回，方便测试和
// 首次迁移前的写入；空串保持空串。已经是封装格式的值不会再包一层。
func Seal(plain string) (string, error) {
	if plain == "" || strings.HasPrefix(plain, blobPrefix) {
		return plain, nil
	}
	mu.RLock()
	on := enabled
	public := pub
	mu.RUnlock()
	if !on || public == nil {
		return plain, nil
	}
	scheme := xwing.Scheme()
	ct, ss, err := scheme.Encapsulate(public)
	if err != nil {
		return "", fmt.Errorf("xwing encapsulate: %w", err)
	}
	if len(ss) != kekSize {
		return "", errors.New("xwing shared secret size")
	}
	block, err := aes.NewCipher(ss)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nil, nonce, []byte(plain), ct)
	buf := make([]byte, 0, len(ct)+len(nonce)+len(sealed))
	buf = append(buf, ct...)
	buf = append(buf, nonce...)
	buf = append(buf, sealed...)
	return blobPrefix + base64.RawStdEncoding.EncodeToString(buf), nil
}

// Open 解封装。非封装字符串原样返回（兼容升级前的明文）。
func Open(stored string) (string, error) {
	if !strings.HasPrefix(stored, blobPrefix) {
		return stored, nil
	}
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(stored, blobPrefix))
	if err != nil {
		return "", err
	}
	ctSize := xwing.Scheme().CiphertextSize()
	if len(raw) < ctSize+12+16 {
		return "", errors.New("sealed blob truncated")
	}
	mu.RLock()
	on := enabled
	sk := priv
	mu.RUnlock()
	if !on || sk == nil {
		return "", errors.New("sealed value but post-quantum key is not loaded")
	}
	ss, err := xwing.Scheme().Decapsulate(sk, raw[:ctSize])
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(ss)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	ns := gcm.NonceSize()
	rest := raw[ctSize:]
	if len(rest) < ns {
		return "", errors.New("sealed blob missing nonce")
	}
	nonce, ciphertext := rest[:ns], rest[ns:]
	plain, err := gcm.Open(nil, nonce, ciphertext, raw[:ctSize])
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

func loadOrCreateKEK(path string) ([]byte, error) {
	if env := strings.TrimSpace(os.Getenv("ONEAUTH_KEK")); env != "" {
		return decodeKEK(env)
	}
	if path == "" {
		return nil, errors.New("ONEAUTH_KEK_PATH is empty and ONEAUTH_KEK is unset")
	}
	if b, err := os.ReadFile(path); err == nil {
		kek, decErr := decodeKEK(strings.TrimSpace(string(b)))
		if decErr != nil {
			return nil, fmt.Errorf("read %s: %w", path, decErr)
		}
		return kek, nil
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	buf := make([]byte, kekSize)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	encoded := base64.RawStdEncoding.EncodeToString(buf)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte(encoded+"\n"), 0o600); err != nil {
		return nil, err
	}
	return buf, nil
}

func decodeKEK(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if enc, err := base64.StdEncoding.DecodeString(s); err == nil && len(enc) == kekSize {
		return enc, nil
	}
	if enc, err := base64.RawStdEncoding.DecodeString(s); err == nil && len(enc) == kekSize {
		return enc, nil
	}
	if enc, err := base64.RawURLEncoding.DecodeString(s); err == nil && len(enc) == kekSize {
		return enc, nil
	}
	return nil, errors.New("ONEAUTH_KEK must be 32 bytes, base64-encoded")
}

func loadOrCreatePrivate(path string, kek []byte) (kem.PrivateKey, error) {
	if b, err := os.ReadFile(path); err == nil {
		raw, decErr := unwrap(kek, strings.TrimSpace(string(b)))
		if decErr != nil {
			return nil, fmt.Errorf("unwrap xwing key: %w", decErr)
		}
		sk, err := xwing.Scheme().UnmarshalBinaryPrivateKey(raw)
		if err != nil {
			return nil, err
		}
		return sk, nil
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	_, sk, err := xwing.Scheme().GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	raw, err := sk.MarshalBinary()
	if err != nil {
		return nil, err
	}
	wrapped, err := wrap(kek, raw)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte(wrapped+"\n"), 0o600); err != nil {
		return nil, err
	}
	return sk, nil
}

func wrap(key, plain []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := gcm.Seal(nonce, nonce, plain, nil)
	return base64.RawStdEncoding.EncodeToString(out), nil
}

func unwrap(key []byte, stored string) ([]byte, error) {
	raw, err := base64.RawStdEncoding.DecodeString(stored)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(raw) < ns {
		return nil, errors.New("wrapped key truncated")
	}
	return gcm.Open(nil, raw[:ns], raw[ns:], nil)
}
