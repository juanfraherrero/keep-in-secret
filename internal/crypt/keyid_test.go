package crypt

import (
	"bytes"
	"errors"
	"testing"
)

// Every new file is v3: its header names the key that encrypted it (#8).
func TestV3HeaderNamesTheKey(t *testing.T) {
	k1, k2 := NewKey(), NewKey()
	if KeyID(k1) == KeyID(k2) || len(KeyID(k1)) != 16 {
		t.Fatalf("key IDs: %q %q", KeyID(k1), KeyID(k2))
	}
	if KeyID(k1) != KeyID(append([]byte{}, k1...)) {
		t.Fatal("key ID is not a function of the key")
	}
	for _, group := range []string{DefaultGroup, "prod"} {
		c, err := NewGroup(k1, group)
		if err != nil {
			t.Fatal(err)
		}
		if c.KeyID() != KeyID(k1) {
			t.Fatalf("cipher key ID %q", c.KeyID())
		}
		ct := c.Encrypt([]byte("A=1\n"))
		if !bytes.HasPrefix(ct, MagicV3) {
			t.Fatalf("%s: not v3: %q", group, ct[:8])
		}
		g, id, ok := HeaderOf(ct)
		if !ok || g != group || id != KeyID(k1) {
			t.Fatalf("HeaderOf = %q %q %v", g, id, ok)
		}
		if g2, ok := GroupOf(ct); !ok || g2 != group {
			t.Fatalf("GroupOf = %q %v", g2, ok)
		}
		// The other key is refused by ID, before any crypto.
		other, _ := NewGroup(k2, group)
		if _, err := other.Decrypt(ct); !errors.Is(err, ErrWrongKey) {
			t.Fatalf("other key: %v", err)
		}
	}
}

// Changing the key ID in the header breaks authentication: a file can't be
// relabeled as "encrypted with the current key".
func TestV3KeyIDAuthenticated(t *testing.T) {
	k := NewKey()
	c, _ := New(k)
	ct := c.Encrypt([]byte("A=1\n"))
	forged := append([]byte{}, ct...)
	forged[len(MagicV3)] ^= 1
	if _, err := c.Decrypt(forged); err == nil {
		t.Fatal("forged key ID accepted")
	}
}

// Files written before v3 (v1 default group, v2 named groups) stay readable,
// carry no key ID, and are never produced again.
func TestLegacyFormatsStillDecrypt(t *testing.T) {
	k := NewKey()
	for _, group := range []string{DefaultGroup, "prod"} {
		c, _ := NewGroup(k, group)
		legacy := c.EncryptLegacy([]byte("OLD=1\n"))
		want := Magic
		if group != DefaultGroup {
			want = MagicV2
		}
		if !bytes.HasPrefix(legacy, want) {
			t.Fatalf("%s legacy header %q", group, legacy[:8])
		}
		got, err := c.Decrypt(legacy)
		if err != nil || string(got) != "OLD=1\n" {
			t.Fatalf("%s legacy decrypt: %v", group, err)
		}
		g, id, ok := HeaderOf(legacy)
		if !ok || g != group || id != "" {
			t.Fatalf("legacy HeaderOf = %q %q %v", g, id, ok)
		}
		if !IsEncrypted(legacy) || !bytes.Equal(c.Encrypt(legacy), legacy) {
			t.Fatal("legacy ciphertext must pass through Encrypt unchanged")
		}
	}
}

func TestHeaderOfRejectsGarbage(t *testing.T) {
	for _, data := range [][]byte{
		nil,
		[]byte("plain"),
		append([]byte{}, MagicV3...),
		append(append([]byte{}, MagicV3...), make([]byte, 8)...),            // no group length
		append(append(append([]byte{}, MagicV3...), make([]byte, 8)...), 0), // empty group
		append(append(append([]byte{}, MagicV3...), make([]byte, 8)...), 9, 'a'),
	} {
		if g, id, ok := HeaderOf(data); ok {
			t.Fatalf("HeaderOf(%q) = %q %q", data, g, id)
		}
	}
}
