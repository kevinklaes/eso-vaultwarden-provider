// Package bwcrypto implements the client-side cryptography of the Bitwarden
// vault protocol that Vaultwarden speaks: key derivation, the "EncString"
// envelope, and the symmetric and asymmetric primitives used to unwrap keys
// and decrypt vault data.
//
// The package only knows about bytes and keys. It performs no I/O and holds no
// state, which keeps it easy to test against fixed vectors.
//
// # Key hierarchy
//
//	master password + salt + KDF ──► master key (32 bytes)
//	master key ──HKDF-Expand──► stretched master key (enc + mac, 64 bytes)
//	stretched master key ──AES-CBC+HMAC──► user key (64 bytes)
//	user key ──AES-CBC+HMAC──► user RSA private key (PKCS#8)
//	RSA private key ──RSA-OAEP──► organization key (64 bytes), one per organization
//	user or organization key ──AES-CBC+HMAC──► item key (64 bytes), optional per item
//	item, organization or user key ──AES-CBC+HMAC──► item fields
package bwcrypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// EncType identifies the algorithm of an EncString. The numeric values are part
// of the wire format.
type EncType int

// Encryption types defined by the Bitwarden protocol.
const (
	// AesCbc256B64 is unauthenticated AES-256-CBC. It is a legacy format and is
	// refused by this package.
	AesCbc256B64 EncType = 0
	// AesCbc128HmacSha256B64 is a legacy format and is refused by this package.
	AesCbc128HmacSha256B64 EncType = 1
	// AesCbc256HmacSha256B64 is AES-256-CBC with an HMAC-SHA256 tag over IV and
	// ciphertext. It protects all symmetric data in current vaults.
	AesCbc256HmacSha256B64 EncType = 2
	// Rsa2048OaepSha256B64 is RSA-OAEP with SHA-256.
	Rsa2048OaepSha256B64 EncType = 3
	// Rsa2048OaepSha1B64 is RSA-OAEP with SHA-1. It wraps organization keys.
	Rsa2048OaepSha1B64 EncType = 4
	// Rsa2048OaepSha256HmacSha256B64 is a deprecated RSA format with a MAC part.
	Rsa2048OaepSha256HmacSha256B64 EncType = 5
	// Rsa2048OaepSha1HmacSha256B64 is a deprecated RSA format with a MAC part.
	Rsa2048OaepSha1HmacSha256B64 EncType = 6
	// CoseEncrypt0B64 is the envelope of the newer ("v2") account encryption.
	// It is recognised so that a clear error can be returned, but not supported.
	CoseEncrypt0B64 EncType = 7
)

var (
	// ErrDecrypt is returned for every failure to authenticate or decrypt
	// data. It deliberately carries no detail, so that callers cannot be used
	// as an oracle.
	ErrDecrypt = errors.New("bwcrypto: decryption failed")

	// ErrUnsupported is returned when data uses an encryption type that this
	// package does not implement.
	ErrUnsupported = errors.New("bwcrypto: unsupported encryption type")

	// ErrMalformed is returned when an EncString cannot be parsed.
	ErrMalformed = errors.New("bwcrypto: malformed encrypted string")
)

// EncString is a parsed encrypted value. Its text form is
//
//	<type>.<part>|<part>|<part>
//
// where each part is standard base64. For AesCbc256HmacSha256B64 the parts are
// IV, ciphertext and MAC. For the RSA types the single part is the ciphertext.
type EncString struct {
	Type EncType
	IV   []byte
	CT   []byte
	MAC  []byte
}

// ParseEncString parses the text form of an encrypted value. It validates the
// shape of the value for its type but does not decrypt anything.
func ParseEncString(s string) (EncString, error) {
	head, rest, ok := strings.Cut(s, ".")
	if !ok {
		// Values without a type prefix are legacy AES-CBC data without a MAC.
		return EncString{}, fmt.Errorf("%w: missing type prefix (legacy unauthenticated data)", ErrUnsupported)
	}
	n, err := strconv.Atoi(head)
	if err != nil || n < 0 {
		return EncString{}, fmt.Errorf("%w: bad type prefix", ErrMalformed)
	}
	e := EncString{Type: EncType(n)}
	parts := strings.Split(rest, "|")

	decode := func(p string) ([]byte, error) {
		b, err := base64.StdEncoding.DecodeString(p)
		if err != nil || len(b) == 0 {
			return nil, fmt.Errorf("%w: bad base64 part", ErrMalformed)
		}
		return b, nil
	}

	switch e.Type {
	case AesCbc256HmacSha256B64:
		if len(parts) != 3 {
			return EncString{}, fmt.Errorf("%w: type 2 needs 3 parts, got %d", ErrMalformed, len(parts))
		}
		if e.IV, err = decode(parts[0]); err != nil {
			return EncString{}, err
		}
		if e.CT, err = decode(parts[1]); err != nil {
			return EncString{}, err
		}
		if e.MAC, err = decode(parts[2]); err != nil {
			return EncString{}, err
		}
		if len(e.IV) != aes.BlockSize || len(e.MAC) != sha256.Size || len(e.CT)%aes.BlockSize != 0 {
			return EncString{}, fmt.Errorf("%w: bad part length", ErrMalformed)
		}
	case Rsa2048OaepSha256B64, Rsa2048OaepSha1B64:
		if len(parts) != 1 {
			return EncString{}, fmt.Errorf("%w: RSA type needs 1 part, got %d", ErrMalformed, len(parts))
		}
		if e.CT, err = decode(parts[0]); err != nil {
			return EncString{}, err
		}
	case Rsa2048OaepSha256HmacSha256B64, Rsa2048OaepSha1HmacSha256B64:
		// Deprecated: ciphertext plus a MAC that current clients ignore.
		if len(parts) != 2 {
			return EncString{}, fmt.Errorf("%w: RSA+HMAC type needs 2 parts, got %d", ErrMalformed, len(parts))
		}
		if e.CT, err = decode(parts[0]); err != nil {
			return EncString{}, err
		}
	case CoseEncrypt0B64:
		return EncString{}, fmt.Errorf("%w: type 7 (account encryption v2) is not supported yet", ErrUnsupported)
	case AesCbc256B64, AesCbc128HmacSha256B64:
		return EncString{}, fmt.Errorf("%w: legacy type %d", ErrUnsupported, n)
	default:
		return EncString{}, fmt.Errorf("%w: type %d", ErrUnsupported, n)
	}
	return e, nil
}

// String returns the text form of the value.
func (e EncString) String() string {
	enc := base64.StdEncoding.EncodeToString
	switch e.Type {
	case AesCbc256HmacSha256B64:
		return fmt.Sprintf("%d.%s|%s|%s", e.Type, enc(e.IV), enc(e.CT), enc(e.MAC))
	default:
		return fmt.Sprintf("%d.%s", e.Type, enc(e.CT))
	}
}

// SymmetricKey is a 64-byte Bitwarden symmetric key: a 32-byte AES-256 key
// followed by a 32-byte HMAC-SHA256 key.
type SymmetricKey struct {
	enc [32]byte
	mac [32]byte
}

// SymmetricKeySize is the length in bytes of a serialised SymmetricKey.
const SymmetricKeySize = 64

// NewSymmetricKey builds a key from its 64-byte serialised form.
func NewSymmetricKey(b []byte) (SymmetricKey, error) {
	var k SymmetricKey
	if len(b) != SymmetricKeySize {
		return k, fmt.Errorf("%w: symmetric key must be %d bytes, got %d", ErrUnsupported, SymmetricKeySize, len(b))
	}
	copy(k.enc[:], b[:32])
	copy(k.mac[:], b[32:])
	return k, nil
}

// GenerateSymmetricKey returns a fresh random key. The provider itself never
// creates keys; this exists for tests and for tools that seed a vault.
func GenerateSymmetricKey() (SymmetricKey, error) {
	b := make([]byte, SymmetricKeySize)
	if _, err := rand.Read(b); err != nil {
		return SymmetricKey{}, err
	}
	return NewSymmetricKey(b)
}

// Bytes returns the 64-byte serialised form of the key.
func (k SymmetricKey) Bytes() []byte {
	out := make([]byte, 0, SymmetricKeySize)
	out = append(out, k.enc[:]...)
	return append(out, k.mac[:]...)
}

// Decrypt authenticates and decrypts a type 2 value. The MAC is checked in
// constant time before any decryption happens.
func (k SymmetricKey) Decrypt(e EncString) ([]byte, error) {
	if e.Type != AesCbc256HmacSha256B64 {
		return nil, fmt.Errorf("%w: type %d is not a symmetric type", ErrUnsupported, e.Type)
	}
	if len(e.IV) != aes.BlockSize || len(e.CT) == 0 || len(e.CT)%aes.BlockSize != 0 {
		return nil, ErrDecrypt
	}
	h := hmac.New(sha256.New, k.mac[:])
	h.Write(e.IV)
	h.Write(e.CT)
	if subtle.ConstantTimeCompare(h.Sum(nil), e.MAC) != 1 {
		return nil, ErrDecrypt
	}
	block, err := aes.NewCipher(k.enc[:])
	if err != nil {
		return nil, ErrDecrypt
	}
	pt := make([]byte, len(e.CT))
	cipher.NewCBCDecrypter(block, e.IV).CryptBlocks(pt, e.CT)
	return pkcs7Unpad(pt)
}

// DecryptString parses and decrypts the text form of a type 2 value.
func (k SymmetricKey) DecryptString(s string) ([]byte, error) {
	e, err := ParseEncString(s)
	if err != nil {
		return nil, err
	}
	return k.Decrypt(e)
}

// Encrypt encrypts plaintext with a random IV. The provider is read-only and
// never calls this; it exists for tests and for tools that seed a vault.
func (k SymmetricKey) Encrypt(plaintext []byte) (EncString, error) {
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return EncString{}, err
	}
	return k.encryptWithIV(plaintext, iv)
}

func (k SymmetricKey) encryptWithIV(plaintext, iv []byte) (EncString, error) {
	block, err := aes.NewCipher(k.enc[:])
	if err != nil {
		return EncString{}, err
	}
	padded := pkcs7Pad(plaintext)
	ct := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, padded)
	h := hmac.New(sha256.New, k.mac[:])
	h.Write(iv)
	h.Write(ct)
	return EncString{Type: AesCbc256HmacSha256B64, IV: iv, CT: ct, MAC: h.Sum(nil)}, nil
}

func pkcs7Pad(b []byte) []byte {
	n := aes.BlockSize - len(b)%aes.BlockSize
	return append(bytes.Clone(b), bytes.Repeat([]byte{byte(n)}, n)...)
}

// pkcs7Unpad removes PKCS#7 padding. It runs only after the MAC has been
// verified, so the padding is authenticated and a plain check is sufficient.
func pkcs7Unpad(b []byte) ([]byte, error) {
	if len(b) == 0 || len(b)%aes.BlockSize != 0 {
		return nil, ErrDecrypt
	}
	n := int(b[len(b)-1])
	if n == 0 || n > aes.BlockSize || n > len(b) {
		return nil, ErrDecrypt
	}
	for _, c := range b[len(b)-n:] {
		if int(c) != n {
			return nil, ErrDecrypt
		}
	}
	return b[:len(b)-n], nil
}
