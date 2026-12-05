package pqc

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func TestSealRoundTrip(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ONEAUTH_KEK", "")
	if err := Init(filepath.Join(dir, "oneauth_kek")); err != nil {
		t.Fatalf("init: %v", err)
	}
	if !Enabled() {
		t.Fatal("expected pqc enabled")
	}
	stored, err := Seal("bot-token-value")
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if !strings.HasPrefix(stored, blobPrefix) {
		t.Fatalf("expected sealed prefix, got %q", stored)
	}
	if strings.Contains(stored, "bot-token-value") {
		t.Fatal("ciphertext must not contain the plaintext")
	}
	opened, err := Open(stored)
	if err != nil || opened != "bot-token-value" {
		t.Fatalf("open = %q err=%v", opened, err)
	}
	// 明文兼容：升级前的值不解封。
	plain, err := Open("still-plaintext")
	if err != nil || plain != "still-plaintext" {
		t.Fatalf("passthrough = %q err=%v", plain, err)
	}
	// 空串保持空串。
	empty, err := Seal("")
	if err != nil || empty != "" {
		t.Fatalf("empty seal = %q err=%v", empty, err)
	}

	// 换一把密钥后旧封装不能解开。
	other := t.TempDir()
	if err := Init(filepath.Join(other, "oneauth_kek")); err != nil {
		t.Fatalf("reinit: %v", err)
	}
	if _, err := Open(stored); err == nil {
		t.Fatal("ciphertext from another key must not open")
	}
}

func TestKEKFromEnv(t *testing.T) {
	dir := t.TempDir()
	kekPath := filepath.Join(dir, "ignored_kek")
	t.Setenv("ONEAUTH_KEK", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	if err := Init(kekPath); err != nil {
		t.Fatalf("init from env: %v", err)
	}
	if _, err := os.Stat(kekPath); err == nil {
		t.Fatal("env KEK must not be written beside the database")
	}
	stored, err := Seal("secret")
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	opened, err := Open(stored)
	if err != nil || opened != "secret" {
		t.Fatalf("open = %q err=%v", opened, err)
	}
}

func TestMLDSASignVerify(t *testing.T) {
	kid, pemText, pub, priv, err := GenerateMLDSA()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if kid == "" || pub == nil || priv == nil {
		t.Fatal("missing key material")
	}
	sk, err := ParseMLDSAPrivate(pemText)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	msg := []byte("oneauth")
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(sk, msg, nil, false, sig); err != nil {
		t.Fatalf("sign: %v", err)
	}
	if !mldsa65.Verify(pub, msg, nil, sig) {
		t.Fatal("verify failed")
	}
	sig[0] ^= 0xff
	if mldsa65.Verify(pub, msg, nil, sig) {
		t.Fatal("tampered signature must fail")
	}
}
