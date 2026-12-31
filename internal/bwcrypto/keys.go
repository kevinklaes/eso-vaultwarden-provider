package bwcrypto

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // RSA-OAEP with SHA-1 is mandated by the protocol for organization keys.
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"hash"
)

// PrivateKey is an account's RSA private key. It unwraps organization keys.
type PrivateKey struct {
	key *rsa.PrivateKey
}

// DecryptUserKey unwraps the account's user key, which the server stores
// encrypted with the stretched master key.
func DecryptUserKey(stretchedMasterKey SymmetricKey, protectedUserKey string) (SymmetricKey, error) {
	raw, err := stretchedMasterKey.DecryptString(protectedUserKey)
	if err != nil {
		return SymmetricKey{}, err
	}
	return NewSymmetricKey(raw)
}

// DecryptPrivateKey unwraps the account's RSA private key, which the server
// stores as PKCS#8 DER encrypted with the user key.
func DecryptPrivateKey(userKey SymmetricKey, protectedPrivateKey string) (*PrivateKey, error) {
	der, err := userKey.DecryptString(protectedPrivateKey)
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, ErrDecrypt
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%w: account private key is not RSA", ErrUnsupported)
	}
	return &PrivateKey{key: key}, nil
}

// Decrypt decrypts an RSA-OAEP value such as a wrapped organization key.
func (p *PrivateKey) Decrypt(e EncString) ([]byte, error) {
	var h hash.Hash
	switch e.Type {
	case Rsa2048OaepSha1B64, Rsa2048OaepSha1HmacSha256B64:
		h = sha1.New() //nolint:gosec // see import comment
	case Rsa2048OaepSha256B64, Rsa2048OaepSha256HmacSha256B64:
		h = sha256.New()
	default:
		return nil, fmt.Errorf("%w: type %d is not an RSA type", ErrUnsupported, e.Type)
	}
	pt, err := rsa.DecryptOAEP(h, nil, p.key, e.CT, nil)
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

// DecryptOrganizationKey unwraps an organization key that was encrypted to the
// account's public key.
func (p *PrivateKey) DecryptOrganizationKey(wrapped string) (SymmetricKey, error) {
	e, err := ParseEncString(wrapped)
	if err != nil {
		return SymmetricKey{}, err
	}
	raw, err := p.Decrypt(e)
	if err != nil {
		return SymmetricKey{}, err
	}
	return NewSymmetricKey(raw)
}

// PublicKeyDER returns the account's public key in the SubjectPublicKeyInfo
// form that the server stores.
func (p *PrivateKey) PublicKeyDER() ([]byte, error) {
	return x509.MarshalPKIXPublicKey(&p.key.PublicKey)
}

// The functions below create and wrap keys. The provider is read-only and never
// calls them; they exist for tests and for tools that seed a vault.

// GeneratePrivateKey creates a 2048-bit RSA key pair.
func GeneratePrivateKey() (*PrivateKey, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	return &PrivateKey{key: key}, nil
}

// EncryptPrivateKey wraps the private key with the user key, in the form the
// server stores.
func EncryptPrivateKey(userKey SymmetricKey, p *PrivateKey) (EncString, error) {
	der, err := x509.MarshalPKCS8PrivateKey(p.key)
	if err != nil {
		return EncString{}, err
	}
	return userKey.Encrypt(der)
}

// EncryptToPublicKey wraps data to an RSA public key given as
// SubjectPublicKeyInfo DER, using RSA-OAEP with SHA-1 (type 4).
func EncryptToPublicKey(publicKeyDER, data []byte) (EncString, error) {
	parsed, err := x509.ParsePKIXPublicKey(publicKeyDER)
	if err != nil {
		return EncString{}, err
	}
	pub, ok := parsed.(*rsa.PublicKey)
	if !ok {
		return EncString{}, fmt.Errorf("%w: public key is not RSA", ErrUnsupported)
	}
	ct, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, pub, data, nil) //nolint:gosec // see import comment
	if err != nil {
		return EncString{}, err
	}
	return EncString{Type: Rsa2048OaepSha1B64, CT: ct}, nil
}
