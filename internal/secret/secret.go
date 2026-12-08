// Package secret seals credential secrets with AES-256-GCM.
// The key comes from ENCRYPTION_KEY / ENCRYPTION_KEY_FILE and is never stored in the database.
package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/argon2"
)

const prefix = "v1:"

var ErrNoKey = errors.New("no encryption key configured (set ENCRYPTION_KEY or ENCRYPTION_KEY_FILE)")

// Box seals and opens secrets.
type Box struct {
	aead cipher.AEAD
	// KeyID is a short fingerprint of the key, stored alongside data so a wrong key is detected at start.
	KeyID string
}

// New derives a 32-byte key from the configured key material.
// A base64 string that decodes to 32 bytes is used directly; anything else is hashed with SHA-256.
func New(material string) (*Box, error) {
	if material == "" {
		return nil, ErrNoKey
	}
	var key []byte
	if b, err := base64.StdEncoding.DecodeString(material); err == nil && len(b) == 32 {
		key = b
	} else {
		h := sha256.Sum256([]byte(material))
		key = h[:]
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	fp := sha256.Sum256(append([]byte("easy-nms-key-id:"), key...))
	return &Box{aead: aead, KeyID: base64.RawURLEncoding.EncodeToString(fp[:8])}, nil
}

// Seal encrypts plaintext. Empty input returns empty output.
func (b *Box) Seal(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := b.aead.Seal(nonce, nonce, []byte(plain), nil)
	return prefix + base64.StdEncoding.EncodeToString(ct), nil
}

// Open decrypts a value produced by Seal.
func (b *Box) Open(sealed string) (string, error) {
	if sealed == "" {
		return "", nil
	}
	if !strings.HasPrefix(sealed, prefix) {
		return "", fmt.Errorf("unknown secret format")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(sealed, prefix))
	if err != nil {
		return "", err
	}
	ns := b.aead.NonceSize()
	if len(raw) < ns {
		return "", fmt.Errorf("secret too short")
	}
	pt, err := b.aead.Open(nil, raw[:ns], raw[ns:], nil)
	if err != nil {
		return "", fmt.Errorf("decrypt secret: wrong ENCRYPTION_KEY or corrupted data")
	}
	return string(pt), nil
}

// PassphraseBox builds a Box from a user passphrase and salt, used for encrypted config exports.
func PassphraseBox(passphrase string, salt []byte) (*Box, error) {
	key := argon2.IDKey([]byte(passphrase), salt, 3, 64*1024, 2, 32)
	return New(base64.StdEncoding.EncodeToString(key))
}
