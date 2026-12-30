package crypt

import (
	"bytes"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

func fixture(t *testing.T, dir string) (key, plain, cipher []byte) {
	t.Helper()
	keyHex, err := os.ReadFile(dir + "/master.hex")
	if err != nil {
		t.Fatal(err)
	}
	key, err = hex.DecodeString(strings.TrimSpace(string(keyHex)))
	if err != nil {
		t.Fatal(err)
	}
	plain, _ = os.ReadFile(dir + "/plain.env")
	cipher, _ = os.ReadFile(dir + "/cipher.bin")
	return key, plain, cipher
}

// Files written by kis before v3 must still decrypt: repositories created
// with older versions keep them until they are re-encrypted.
func TestFormatV1StillDecrypts(t *testing.T) {
	key, plain, v1 := fixture(t, "testdata/v1")
	c, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Decrypt(v1)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("cannot decrypt v1 fixture: %v", err)
	}
	if !bytes.Equal(c.EncryptLegacy(plain), v1) {
		t.Fatal("legacy encoding changed: v1 fixture no longer matches")
	}
}

// The v3 format is frozen: every future version must decrypt this fixture
// and, given the same key and plaintext, produce identical bytes. Otherwise
// existing repositories would fail to unlock, or every encrypted file would
// suddenly look modified.
func TestFormatV3Frozen(t *testing.T) {
	key, plain, want := fixture(t, "testdata/v3")
	c, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Decrypt(want)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("cannot decrypt v3 fixture: %v", err)
	}
	if !bytes.Equal(c.Encrypt(plain), want) {
		t.Fatal("encryption output changed: v3 repositories would show every secret as modified")
	}
}
