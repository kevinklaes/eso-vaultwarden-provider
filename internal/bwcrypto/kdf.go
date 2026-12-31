package bwcrypto

import (
	"crypto/hkdf"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// KDFType identifies the key derivation function of an account. The numeric
// values are part of the wire format.
type KDFType int

// Key derivation functions defined by the Bitwarden protocol.
const (
	KDFPBKDF2SHA256 KDFType = 0
	KDFArgon2id     KDFType = 1
)

// KDFConfig holds the key derivation settings the server reports for an
// account.
type KDFConfig struct {
	Type KDFType
	// Iterations is the PBKDF2 iteration count or the Argon2id time cost.
	Iterations int
	// MemoryMiB is the Argon2id memory cost in MiB. Unused for PBKDF2.
	MemoryMiB int
	// Parallelism is the Argon2id parallelism. Unused for PBKDF2.
	Parallelism int
}

// Bounds for KDF settings. The settings come from the server, so they are
// checked before use: a hostile or broken server must not be able to make the
// provider burn unbounded CPU or memory, or accept a trivially weak setting.
const (
	minPBKDF2Iterations = 5_000
	maxPBKDF2Iterations = 5_000_000
	minArgon2Iterations = 1
	maxArgon2Iterations = 16
	minArgon2MemoryMiB  = 16
	maxArgon2MemoryMiB  = 1024
	minArgon2Parallel   = 1
	maxArgon2Parallel   = 16
)

// Validate reports whether the settings are within the accepted bounds.
func (c KDFConfig) Validate() error {
	switch c.Type {
	case KDFPBKDF2SHA256:
		if c.Iterations < minPBKDF2Iterations || c.Iterations > maxPBKDF2Iterations {
			return fmt.Errorf("bwcrypto: PBKDF2 iterations %d outside [%d, %d]", c.Iterations, minPBKDF2Iterations, maxPBKDF2Iterations)
		}
	case KDFArgon2id:
		if c.Iterations < minArgon2Iterations || c.Iterations > maxArgon2Iterations {
			return fmt.Errorf("bwcrypto: Argon2id iterations %d outside [%d, %d]", c.Iterations, minArgon2Iterations, maxArgon2Iterations)
		}
		if c.MemoryMiB < minArgon2MemoryMiB || c.MemoryMiB > maxArgon2MemoryMiB {
			return fmt.Errorf("bwcrypto: Argon2id memory %d MiB outside [%d, %d]", c.MemoryMiB, minArgon2MemoryMiB, maxArgon2MemoryMiB)
		}
		if c.Parallelism < minArgon2Parallel || c.Parallelism > maxArgon2Parallel {
			return fmt.Errorf("bwcrypto: Argon2id parallelism %d outside [%d, %d]", c.Parallelism, minArgon2Parallel, maxArgon2Parallel)
		}
	default:
		return fmt.Errorf("%w: KDF type %d", ErrUnsupported, c.Type)
	}
	return nil
}

// NormalizeSalt returns the salt form of an account email address: trimmed and
// lower-cased, as the official clients do.
func NormalizeSalt(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

// DeriveMasterKey derives the 32-byte master key from the master password.
// The salt is the account's email address; it is normalised with
// NormalizeSalt. For Argon2id the protocol hashes the salt with SHA-256 first.
func DeriveMasterKey(password []byte, salt string, cfg KDFConfig) ([]byte, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	salt = NormalizeSalt(salt)
	switch cfg.Type {
	case KDFPBKDF2SHA256:
		return pbkdf2.Key(sha256.New, string(password), []byte(salt), cfg.Iterations, 32)
	case KDFArgon2id:
		saltHash := sha256.Sum256([]byte(salt))
		return argon2.IDKey(password, saltHash[:], uint32(cfg.Iterations), uint32(cfg.MemoryMiB)*1024, uint8(cfg.Parallelism), 32), nil
	}
	return nil, fmt.Errorf("%w: KDF type %d", ErrUnsupported, cfg.Type)
}

// StretchMasterKey expands the 32-byte master key into the 64-byte stretched
// master key that protects the user key. It uses HKDF-Expand with SHA-256 and
// the info strings "enc" and "mac"; the master key is used as the pseudorandom
// key directly, without an extract step.
func StretchMasterKey(masterKey []byte) (SymmetricKey, error) {
	if len(masterKey) != 32 {
		return SymmetricKey{}, fmt.Errorf("bwcrypto: master key must be 32 bytes, got %d", len(masterKey))
	}
	enc, err := hkdf.Expand(sha256.New, masterKey, "enc", 32)
	if err != nil {
		return SymmetricKey{}, err
	}
	mac, err := hkdf.Expand(sha256.New, masterKey, "mac", 32)
	if err != nil {
		return SymmetricKey{}, err
	}
	return NewSymmetricKey(append(enc, mac...))
}

// MasterPasswordHash returns the value a client sends to the server to prove
// knowledge of the master password: PBKDF2-SHA256 of the master key, salted
// with the password, one iteration, base64-encoded. The provider signs in with
// an API key and never sends this; it exists for tests and seeding tools.
func MasterPasswordHash(masterKey, password []byte) (string, error) {
	h, err := pbkdf2.Key(sha256.New, string(masterKey), password, 1, 32)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(h), nil
}
