package bwcrypto

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

// vectors mirrors testdata/vectors.json, which is produced by
// testdata/gen_vectors.py with Python's hashlib and the cryptography package.
type vectors struct {
	Password string `json:"password"`
	Email    string `json:"email"`
	PBKDF2   struct {
		Iterations int    `json:"iterations"`
		MasterKey  string `json:"masterKey"`
	} `json:"pbkdf2"`
	Argon2id struct {
		Iterations  int    `json:"iterations"`
		MemoryMiB   int    `json:"memoryMiB"`
		Parallelism int    `json:"parallelism"`
		MasterKey   string `json:"masterKey"`
	} `json:"argon2id"`
	StretchedMasterKey  string `json:"stretchedMasterKey"`
	MasterPasswordHash  string `json:"masterPasswordHash"`
	UserKey             string `json:"userKey"`
	ProtectedUserKey    string `json:"protectedUserKey"`
	ProtectedPrivateKey string `json:"protectedPrivateKey"`
	PublicKeyDER        string `json:"publicKeyDER"`
	OrgKey              string `json:"orgKey"`
	OrgKeyWrappedSha1   string `json:"orgKeyWrappedSha1"`
	OrgKeyWrappedSha256 string `json:"orgKeyWrappedSha256"`
	ItemKey             string `json:"itemKey"`
	ProtectedItemKey    string `json:"protectedItemKey"`
	Fields              []struct {
		Plaintext string `json:"plaintext"`
		Encrypted string `json:"encrypted"`
	} `json:"fields"`
}

func loadVectors(t *testing.T) vectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDeriveMasterKeyPBKDF2(t *testing.T) {
	v := loadVectors(t)
	got, err := DeriveMasterKey([]byte(v.Password), v.Email, KDFConfig{Type: KDFPBKDF2SHA256, Iterations: v.PBKDF2.Iterations})
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(got) != v.PBKDF2.MasterKey {
		t.Fatalf("master key mismatch: got %x", got)
	}
}

func TestDeriveMasterKeyArgon2id(t *testing.T) {
	v := loadVectors(t)
	cfg := KDFConfig{Type: KDFArgon2id, Iterations: v.Argon2id.Iterations, MemoryMiB: v.Argon2id.MemoryMiB, Parallelism: v.Argon2id.Parallelism}
	got, err := DeriveMasterKey([]byte(v.Password), v.Email, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(got) != v.Argon2id.MasterKey {
		t.Fatalf("master key mismatch: got %x", got)
	}
}

func TestKDFConfigValidate(t *testing.T) {
	cases := []struct {
		name string
		cfg  KDFConfig
		ok   bool
	}{
		{"pbkdf2 default", KDFConfig{Type: KDFPBKDF2SHA256, Iterations: 600000}, true},
		{"pbkdf2 too low", KDFConfig{Type: KDFPBKDF2SHA256, Iterations: 1}, false},
		{"pbkdf2 too high", KDFConfig{Type: KDFPBKDF2SHA256, Iterations: 50_000_000}, false},
		{"argon2 default", KDFConfig{Type: KDFArgon2id, Iterations: 3, MemoryMiB: 64, Parallelism: 4}, true},
		{"argon2 no memory", KDFConfig{Type: KDFArgon2id, Iterations: 3, Parallelism: 4}, false},
		{"argon2 huge memory", KDFConfig{Type: KDFArgon2id, Iterations: 3, MemoryMiB: 1 << 20, Parallelism: 4}, false},
		{"argon2 no lanes", KDFConfig{Type: KDFArgon2id, Iterations: 3, MemoryMiB: 64}, false},
		{"argon2 zero iterations", KDFConfig{Type: KDFArgon2id, MemoryMiB: 64, Parallelism: 4}, false},
		{"unknown type", KDFConfig{Type: 9, Iterations: 600000}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.Validate()
			if (err == nil) != tc.ok {
				t.Fatalf("Validate() = %v, want ok=%v", err, tc.ok)
			}
			if _, derr := DeriveMasterKey([]byte("pw"), "a@b.c", tc.cfg); (derr == nil) != tc.ok && tc.cfg.Iterations < 1_000_000 {
				t.Fatalf("DeriveMasterKey() = %v, want ok=%v", derr, tc.ok)
			}
		})
	}
}

func TestStretchAndPasswordHash(t *testing.T) {
	v := loadVectors(t)
	mk := mustHex(t, v.PBKDF2.MasterKey)
	stretched, err := StretchMasterKey(mk)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(stretched.Bytes()) != v.StretchedMasterKey {
		t.Fatalf("stretched key mismatch: got %x", stretched.Bytes())
	}
	hash, err := MasterPasswordHash(mk, []byte(v.Password))
	if err != nil {
		t.Fatal(err)
	}
	if hash != v.MasterPasswordHash {
		t.Fatalf("password hash mismatch: got %s", hash)
	}
	if _, err := StretchMasterKey(mk[:31]); err == nil {
		t.Fatal("StretchMasterKey accepted a short key")
	}
}

// TestKeyChain walks the whole hierarchy with the independent vectors: master
// password to user key, private key, organization key, item key and fields.
func TestKeyChain(t *testing.T) {
	v := loadVectors(t)
	mk, err := DeriveMasterKey([]byte(v.Password), v.Email, KDFConfig{Type: KDFPBKDF2SHA256, Iterations: v.PBKDF2.Iterations})
	if err != nil {
		t.Fatal(err)
	}
	stretched, err := StretchMasterKey(mk)
	if err != nil {
		t.Fatal(err)
	}
	userKey, err := DecryptUserKey(stretched, v.ProtectedUserKey)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(userKey.Bytes()) != v.UserKey {
		t.Fatal("user key mismatch")
	}
	priv, err := DecryptPrivateKey(userKey, v.ProtectedPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := priv.PublicKeyDER()
	if err != nil {
		t.Fatal(err)
	}
	if base64.StdEncoding.EncodeToString(pub) != v.PublicKeyDER {
		t.Fatal("public key mismatch")
	}
	for name, wrapped := range map[string]string{"sha1": v.OrgKeyWrappedSha1, "sha256": v.OrgKeyWrappedSha256} {
		orgKey, err := priv.DecryptOrganizationKey(wrapped)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if hex.EncodeToString(orgKey.Bytes()) != v.OrgKey {
			t.Fatalf("%s: organization key mismatch", name)
		}
	}
	orgKey, _ := NewSymmetricKey(mustHex(t, v.OrgKey))
	rawItemKey, err := orgKey.DecryptString(v.ProtectedItemKey)
	if err != nil {
		t.Fatal(err)
	}
	itemKey, err := NewSymmetricKey(rawItemKey)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(itemKey.Bytes()) != v.ItemKey {
		t.Fatal("item key mismatch")
	}
	for _, f := range v.Fields {
		got, err := itemKey.DecryptString(f.Encrypted)
		if err != nil {
			t.Fatalf("field %q: %v", f.Plaintext, err)
		}
		if string(got) != f.Plaintext {
			t.Fatalf("field mismatch: got %q want %q", got, f.Plaintext)
		}
	}
}

func TestWrongPasswordFailsGenerically(t *testing.T) {
	v := loadVectors(t)
	mk, err := DeriveMasterKey([]byte("wrong password"), v.Email, KDFConfig{Type: KDFPBKDF2SHA256, Iterations: v.PBKDF2.Iterations})
	if err != nil {
		t.Fatal(err)
	}
	stretched, _ := StretchMasterKey(mk)
	if _, err := DecryptUserKey(stretched, v.ProtectedUserKey); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("got %v, want ErrDecrypt", err)
	}
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	key, err := GenerateSymmetricKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 1, 15, 16, 17, 31, 32, 33, 4096} {
		pt := bytes.Repeat([]byte{0xA5}, n)
		e, err := key.Encrypt(pt)
		if err != nil {
			t.Fatal(err)
		}
		got, err := key.DecryptString(e.String())
		if err != nil {
			t.Fatalf("len %d: %v", n, err)
		}
		if !bytes.Equal(got, pt) {
			t.Fatalf("len %d: round trip mismatch", n)
		}
	}
}

func TestDecryptRejectsTampering(t *testing.T) {
	key, _ := GenerateSymmetricKey()
	other, _ := GenerateSymmetricKey()
	e, err := key.Encrypt([]byte("attack at dawn"))
	if err != nil {
		t.Fatal(err)
	}
	flip := func(b []byte) []byte {
		c := bytes.Clone(b)
		c[0] ^= 0x01
		return c
	}
	cases := map[string]EncString{
		"iv":  {Type: e.Type, IV: flip(e.IV), CT: e.CT, MAC: e.MAC},
		"ct":  {Type: e.Type, IV: e.IV, CT: flip(e.CT), MAC: e.MAC},
		"mac": {Type: e.Type, IV: e.IV, CT: e.CT, MAC: flip(e.MAC)},
	}
	for name, tampered := range cases {
		if _, err := key.Decrypt(tampered); !errors.Is(err, ErrDecrypt) {
			t.Errorf("%s: got %v, want ErrDecrypt", name, err)
		}
	}
	if _, err := other.Decrypt(e); !errors.Is(err, ErrDecrypt) {
		t.Errorf("wrong key: got %v, want ErrDecrypt", err)
	}
}

func TestParseEncString(t *testing.T) {
	b := func(n int) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, n)) }
	cases := []struct {
		name string
		in   string
		want error
	}{
		{"valid type 2", "2." + b(16) + "|" + b(32) + "|" + b(32), nil},
		{"valid type 4", "4." + b(256), nil},
		{"valid type 3", "3." + b(256), nil},
		{"valid type 6", "6." + b(256) + "|" + b(32), nil},
		{"no prefix", b(16) + "|" + b(32), ErrUnsupported},
		{"legacy type 0", "0." + b(16) + "|" + b(32), ErrUnsupported},
		{"legacy type 1", "1." + b(16) + "|" + b(32) + "|" + b(32), ErrUnsupported},
		{"v2 type 7", "7." + b(64), ErrUnsupported},
		{"unknown type", "42." + b(16), ErrUnsupported},
		{"bad prefix", "x." + b(16), ErrMalformed},
		{"negative prefix", "-1." + b(16), ErrMalformed},
		{"type 2 two parts", "2." + b(16) + "|" + b(32), ErrMalformed},
		{"type 2 short iv", "2." + b(8) + "|" + b(32) + "|" + b(32), ErrMalformed},
		{"type 2 short mac", "2." + b(16) + "|" + b(32) + "|" + b(16), ErrMalformed},
		{"type 2 ragged ct", "2." + b(16) + "|" + b(33) + "|" + b(32), ErrMalformed},
		{"type 2 bad base64", "2.!!!|" + b(32) + "|" + b(32), ErrMalformed},
		{"type 2 empty part", "2.|" + b(32) + "|" + b(32), ErrMalformed},
		{"type 4 two parts", "4." + b(256) + "|" + b(32), ErrMalformed},
		{"empty", "", ErrUnsupported},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e, err := ParseEncString(tc.in)
			if tc.want == nil {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if e.Type != AesCbc256HmacSha256B64 && e.Type != Rsa2048OaepSha1HmacSha256B64 && e.String() != tc.in {
					t.Fatalf("String() = %q, want %q", e.String(), tc.in)
				}
				if e.Type == AesCbc256HmacSha256B64 && e.String() != tc.in {
					t.Fatalf("String() = %q, want %q", e.String(), tc.in)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestV2ErrorNamesTheCause(t *testing.T) {
	_, err := ParseEncString("7." + base64.StdEncoding.EncodeToString([]byte("cose")))
	if err == nil || !strings.Contains(err.Error(), "account encryption v2") {
		t.Fatalf("error should name account encryption v2, got %v", err)
	}
}

func TestSymmetricKeySize(t *testing.T) {
	if _, err := NewSymmetricKey(make([]byte, 32)); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("32-byte key: got %v, want ErrUnsupported", err)
	}
	k, err := NewSymmetricKey(bytes.Repeat([]byte{7}, 64))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k.Bytes(), bytes.Repeat([]byte{7}, 64)) {
		t.Fatal("Bytes() does not round-trip")
	}
}

func TestRSARoundTripAndErrors(t *testing.T) {
	priv, err := GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	userKey, _ := GenerateSymmetricKey()
	orgKey, _ := GenerateSymmetricKey()

	wrappedPriv, err := EncryptPrivateKey(userKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	priv2, err := DecryptPrivateKey(userKey, wrappedPriv.String())
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := priv2.PublicKeyDER()
	wrappedOrg, err := EncryptToPublicKey(pub, orgKey.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	got, err := priv.DecryptOrganizationKey(wrappedOrg.String())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Bytes(), orgKey.Bytes()) {
		t.Fatal("organization key round trip mismatch")
	}

	// A key wrapped to someone else must fail with the generic error.
	stranger, _ := GeneratePrivateKey()
	if _, err := stranger.DecryptOrganizationKey(wrappedOrg.String()); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("got %v, want ErrDecrypt", err)
	}
	// A symmetric value is not an RSA value.
	sym, _ := userKey.Encrypt([]byte("x"))
	if _, err := priv.Decrypt(sym); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("got %v, want ErrUnsupported", err)
	}
	// An RSA value is not a symmetric value.
	if _, err := userKey.Decrypt(wrappedOrg); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("got %v, want ErrUnsupported", err)
	}
	// Garbage that authenticates but is not a PKCS#8 key.
	junk, _ := userKey.Encrypt([]byte("not a key"))
	if _, err := DecryptPrivateKey(userKey, junk.String()); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("got %v, want ErrDecrypt", err)
	}
	if _, err := EncryptToPublicKey([]byte("junk"), []byte("x")); err == nil {
		t.Fatal("EncryptToPublicKey accepted a junk key")
	}
}

func FuzzParseEncString(f *testing.F) {
	for _, s := range []string{"", "2.AAAA|BBBB|CCCC", "4.AAAA", "7.x", "2.|||", "0.a|b", "999999999999999999999.a"} {
		f.Add(s)
	}
	key, _ := NewSymmetricKey(bytes.Repeat([]byte{3}, 64))
	f.Fuzz(func(t *testing.T, s string) {
		e, err := ParseEncString(s)
		if err != nil {
			return
		}
		// Whatever parses must never panic when decrypted.
		_, _ = key.Decrypt(e)
	})
}
