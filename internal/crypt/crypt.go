// Package crypt implements the deterministic, authenticated encryption used
// for files stored in git.
//
// Encryption must be deterministic: git compares blobs by content, so the same
// plaintext has to produce the same ciphertext or every encrypted file would
// always look modified. We use AES-256-GCM with a synthetic nonce derived from
// HMAC-SHA256(macKey, plaintext). A nonce only repeats when the plaintext is
// identical, in which case the ciphertext is identical too, so GCM's
// nonce-reuse problem never arises. Decryption re-derives the nonce from the
// recovered plaintext and rejects any mismatch.
//
// File format v1, used for the default group before v3:
//
//	Magic (8 bytes) | nonce (12 bytes) | GCM ciphertext+tag
//
// Format v2, for files in a named group before v3 (each group has its own
// master key):
//
//	MagicV2 (8 bytes) | group length (1 byte) | group | nonce | ciphertext+tag
//
// Format v3, written for every group since kis 0.4 (#8):
//
//	MagicV3 (8 bytes) | key ID (8 bytes) | group length (1 byte) | group | nonce | ciphertext+tag
//
// The key ID (see KeyID) names the master key that encrypted the file, so kis
// can tell a file encrypted with a retired key from a damaged one, and
// `kis status` can check it without any key. v1 and v2 files are still
// decrypted, but never written.
//
// The header is the GCM additional data, so neither the group nor the key ID
// can be changed without failing authentication.
package crypt

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

// KeySize is the size in bytes of a repository master key.
const KeySize = 32

const nonceSize = 12

// Magic prefixes every encrypted file. It starts with a NUL byte so git treats
// encrypted content as binary.
var Magic = []byte("\x00KIS\x00v1\x00")

// MagicV2 prefixed files encrypted for a named group before v3.
var MagicV2 = []byte("\x00KIS\x00v2\x00")

// MagicV3 prefixes every file kis writes: its header carries the key ID.
var MagicV3 = []byte("\x00KIS\x00v3\x00")

// keyIDSize is the size in bytes of a key ID in a v3 header.
const keyIDSize = 8

// DefaultGroup holds every file .gitencrypt doesn't assign to a group.
const DefaultGroup = "default"

var ErrNotEncrypted = errors.New("content is not kis-encrypted")
var ErrAuth = errors.New("decryption failed: wrong key or corrupted content")
var ErrWrongGroup = errors.New("encrypted for a different group")

// ErrWrongKey is a v3 file whose header names another master key.
var ErrWrongKey = errors.New("encrypted with a different key")

// ErrUnknownKey is a file encrypted with a key the caller doesn't have.
var ErrUnknownKey = errors.New("encrypted with a key this clone doesn't have")

// KeyID is a short public name for a master key: 16 hex characters derived
// with HKDF under their own label, so it reveals nothing about the key or the
// keys derived from it. .kis/keys/GROUP.id holds the current one.
func KeyID(master []byte) string {
	id, err := hkdf.Key(sha256.New, master, nil, "kis key id v1", keyIDSize)
	if err != nil {
		panic(err)
	}
	return hex.EncodeToString(id)
}

// NewKey returns a fresh random master key.
func NewKey() []byte {
	k := make([]byte, KeySize)
	if _, err := rand.Read(k); err != nil {
		panic(err)
	}
	return k
}

// IsEncrypted reports whether data carries a kis header.
func IsEncrypted(data []byte) bool {
	return bytes.HasPrefix(data, Magic) || bytes.HasPrefix(data, MagicV2) || bytes.HasPrefix(data, MagicV3)
}

// GroupOf returns the group data was encrypted for, read from its header.
func GroupOf(data []byte) (string, bool) {
	g, _, ok := HeaderOf(data)
	return g, ok
}

// HeaderOf reads the group and the key ID from data's header. The key ID is
// empty for v1 and v2 files, which don't record it.
func HeaderOf(data []byte) (group, keyID string, ok bool) {
	switch {
	case bytes.HasPrefix(data, Magic):
		return DefaultGroup, "", true
	case bytes.HasPrefix(data, MagicV2):
		if h, ok := headerV2(data); ok {
			return string(h[len(MagicV2)+1:]), "", true
		}
	case bytes.HasPrefix(data, MagicV3):
		if h, ok := headerV3(data); ok {
			id := h[len(MagicV3) : len(MagicV3)+keyIDSize]
			return string(h[len(MagicV3)+keyIDSize+1:]), hex.EncodeToString(id), true
		}
	}
	return "", "", false
}

// headerV3 returns the v3 header (magic, key ID, length byte and group).
func headerV3(data []byte) ([]byte, bool) {
	n := len(MagicV3) + keyIDSize
	if !bytes.HasPrefix(data, MagicV3) || len(data) <= n {
		return nil, false
	}
	end := n + 1 + int(data[n])
	if end > len(data) || end == n+1 {
		return nil, false
	}
	return data[:end], true
}

// headerV2 returns the v2 header (magic, length byte and group name).
func headerV2(data []byte) ([]byte, bool) {
	if !bytes.HasPrefix(data, MagicV2) || len(data) <= len(MagicV2) {
		return nil, false
	}
	end := len(MagicV2) + 1 + int(data[len(MagicV2)])
	if end > len(data) || end == len(MagicV2)+1 {
		return nil, false
	}
	return data[:end], true
}

// Cipher encrypts and decrypts file contents with keys derived from a master key.
type Cipher struct {
	aead   cipher.AEAD
	macKey []byte
	group  string
	keyID  string
	header []byte // the v3 header written before the nonce
	legacy []byte // the v1 or v2 header this group's files had before v3
}

// New returns the cipher for the default group.
func New(master []byte) (*Cipher, error) { return NewGroup(master, DefaultGroup) }

// NewGroup returns the cipher for files in group, keyed by that group's master key.
func NewGroup(master []byte, group string) (*Cipher, error) {
	if len(master) != KeySize {
		return nil, errors.New("invalid master key size")
	}
	legacy := Magic
	if group != DefaultGroup {
		if group == "" || len(group) > 255 {
			return nil, errors.New("invalid group name")
		}
		legacy = append(append(append([]byte{}, MagicV2...), byte(len(group))), group...)
	}
	keyID := KeyID(master)
	rawID, _ := hex.DecodeString(keyID)
	header := append(append(append(append([]byte{}, MagicV3...), rawID...), byte(len(group))), group...)
	encKey, err := hkdf.Key(sha256.New, master, nil, "kis file encryption v1", 32)
	if err != nil {
		return nil, err
	}
	macKey, err := hkdf.Key(sha256.New, master, nil, "kis file nonce v1", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Cipher{aead: aead, macKey: macKey, group: group, keyID: keyID, header: header, legacy: legacy}, nil
}

// KeyID is the ID of the master key this cipher uses.
func (c *Cipher) KeyID() string { return c.keyID }

func (c *Cipher) nonce(plain []byte) []byte {
	m := hmac.New(sha256.New, c.macKey)
	m.Write(plain)
	return m.Sum(nil)[:nonceSize]
}

// Encrypt returns the encrypted form of plain. Content that is already
// encrypted is returned unchanged so the clean filter is idempotent.
func (c *Cipher) Encrypt(plain []byte) []byte {
	if IsEncrypted(plain) {
		return plain
	}
	return c.seal(c.header, plain)
}

// EncryptLegacy writes the pre-v3 format (v1, or v2 for a named group), as
// kis before 0.4 did. kis itself never calls it: tests use it to make the
// files old repositories still hold.
func (c *Cipher) EncryptLegacy(plain []byte) []byte { return c.seal(c.legacy, plain) }

func (c *Cipher) seal(header, plain []byte) []byte {
	nonce := c.nonce(plain)
	out := make([]byte, 0, len(header)+nonceSize+len(plain)+c.aead.Overhead())
	out = append(out, header...)
	out = append(out, nonce...)
	return c.aead.Seal(out, nonce, plain, header)
}

func (c *Cipher) Decrypt(data []byte) ([]byte, error) {
	if !IsEncrypted(data) {
		return nil, ErrNotEncrypted
	}
	group, keyID, ok := HeaderOf(data)
	if !ok {
		return nil, ErrAuth
	}
	if group != c.group {
		return nil, ErrWrongGroup
	}
	header := c.legacy
	if bytes.HasPrefix(data, MagicV3) {
		if keyID != c.keyID {
			return nil, ErrWrongKey
		}
		header = c.header
	}
	if !bytes.HasPrefix(data, header) {
		return nil, ErrAuth
	}
	rest := data[len(header):]
	if len(rest) < nonceSize+c.aead.Overhead() {
		return nil, ErrAuth
	}
	nonce, ct := rest[:nonceSize], rest[nonceSize:]
	plain, err := c.aead.Open(nil, nonce, ct, header)
	if err != nil {
		return nil, ErrAuth
	}
	if !hmac.Equal(nonce, c.nonce(plain)) {
		return nil, ErrAuth
	}
	return plain, nil
}
