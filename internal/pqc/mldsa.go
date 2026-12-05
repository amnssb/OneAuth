package pqc

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"errors"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const mlDSAPemType = "ML-DSA-65 PRIVATE KEY"

// AlgMLDSA 是 JOSE 里 ML-DSA-65 的算法名，与 FIPS 204 参数集对应。
const AlgMLDSA = "ML-DSA-65"

// GenerateMLDSA 生成一把 ML-DSA-65 密钥，返回 kid、PKCS8 风格的 PEM
// 私钥以及可用的密钥对象。kid 取公钥字节 SHA-256 的前 8 字节。
func GenerateMLDSA() (kid, privatePEM string, pub *mldsa65.PublicKey, priv *mldsa65.PrivateKey, err error) {
	pub, priv, err = mldsa65.GenerateKey(nil)
	if err != nil {
		return "", "", nil, nil, err
	}
	pubBytes, err := pub.MarshalBinary()
	if err != nil {
		return "", "", nil, nil, err
	}
	skBytes, err := priv.MarshalBinary()
	if err != nil {
		return "", "", nil, nil, err
	}
	sum := sha256.Sum256(pubBytes)
	kid = base64.RawURLEncoding.EncodeToString(sum[:8])
	privatePEM = string(pem.EncodeToMemory(&pem.Block{Type: mlDSAPemType, Bytes: skBytes}))
	return kid, privatePEM, pub, priv, nil
}

// ParseMLDSAPrivate 解析 GenerateMLDSA 写出的 PEM。
func ParseMLDSAPrivate(data string) (*mldsa65.PrivateKey, error) {
	block, _ := pem.Decode([]byte(data))
	if block == nil || block.Type != mlDSAPemType {
		return nil, errors.New("无法解析 ML-DSA-65 私钥")
	}
	sk := new(mldsa65.PrivateKey)
	if err := sk.UnmarshalBinary(block.Bytes); err != nil {
		return nil, err
	}
	return sk, nil
}

// PublicFromPrivate 从私钥导出公钥。
func PublicFromPrivate(sk *mldsa65.PrivateKey) (*mldsa65.PublicKey, error) {
	if sk == nil {
		return nil, errors.New("nil mldsa key")
	}
	pk := sk.Public().(*mldsa65.PublicKey)
	return pk, nil
}

// MLDSAPEM 判断一段文本是不是 ML-DSA 私钥 PEM（解封之后）。
func MLDSAPEM(data string) bool {
	block, _ := pem.Decode([]byte(data))
	return block != nil && block.Type == mlDSAPemType
}
