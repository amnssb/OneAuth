package oidc

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	jwtLib "github.com/golang-jwt/jwt/v5"

	"oneauth/internal/database"
	"oneauth/internal/pqc"
)

func init() {
	jwtLib.RegisterSigningMethod(pqc.AlgMLDSA, func() jwtLib.SigningMethod { return mlDSAMethod{} })
}

// mlDSAMethod 把 ML-DSA-65 接到 golang-jwt。只有显式选择该算法的客户端
// 会用它签发；默认仍是 RS256。
type mlDSAMethod struct{}

func (mlDSAMethod) Alg() string { return pqc.AlgMLDSA }

func (mlDSAMethod) Sign(signingString string, key interface{}) ([]byte, error) {
	sk, ok := key.(*mldsa65.PrivateKey)
	if !ok {
		return nil, jwtLib.ErrInvalidKeyType
	}
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(sk, []byte(signingString), nil, false, sig); err != nil {
		return nil, err
	}
	return sig, nil
}

func (mlDSAMethod) Verify(signingString string, sig []byte, key interface{}) error {
	pk, ok := key.(*mldsa65.PublicKey)
	if !ok {
		return jwtLib.ErrInvalidKeyType
	}
	if !mldsa65.Verify(pk, []byte(signingString), nil, sig) {
		return jwtLib.ErrSignatureInvalid
	}
	return nil
}

func clientSigningAlg(clientID string) string {
	var alg string
	err := database.DB.QueryRow(
		"SELECT COALESCE(token_signing_alg, 'RS256') FROM oidc_clients WHERE client_id = ?", clientID,
	).Scan(&alg)
	if err != nil || alg != pqc.AlgMLDSA {
		return "RS256"
	}
	return pqc.AlgMLDSA
}

func signJWT(slug, alg string, claims jwtLib.MapClaims) (string, error) {
	if alg == pqc.AlgMLDSA {
		key, kid, err := TenantMLDSAKey(slug)
		if err != nil {
			return "", err
		}
		tok := jwtLib.NewWithClaims(mlDSAMethod{}, claims)
		tok.Header["kid"] = kid
		return tok.SignedString(key)
	}
	key, kid, err := TenantSigningKey(slug)
	if err != nil {
		return "", err
	}
	tok := jwtLib.NewWithClaims(jwtLib.SigningMethodRS256, claims)
	tok.Header["kid"] = kid
	return tok.SignedString(key)
}

func pkceS256(verifier, challenge string) bool {
	sum := sha256.Sum256([]byte(verifier))
	got := base64.RawURLEncoding.EncodeToString(sum[:])
	if len(got) != len(challenge) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(challenge)) == 1
}
