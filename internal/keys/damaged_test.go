package keys

import (
	"testing"

	"filippo.io/age"
)

// Issue #39: kis unlock skips an access file only when it isn't a valid age
// file; a valid one for someone else's key is an ordinary "not yours".
func TestDamaged(t *testing.T) {
	other, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	valid, err := Wrap([]byte("0123456789abcdef0123456789abcdef"), []string{other.Recipient().String()})
	if err != nil {
		t.Fatal(err)
	}
	if Damaged(valid) {
		t.Fatal("a valid access file for another key counts as damaged")
	}
	conflict := "<<<<<<< HEAD\n" + string(valid) + "=======\n" + string(valid) + ">>>>>>> branch\n"
	for name, data := range map[string]string{
		"garbage":   "not an age file\n",
		"empty":     "",
		"truncated": string(valid[:40]),
		"conflict":  conflict,
	} {
		if !Damaged([]byte(data)) {
			t.Errorf("%s: not reported as damaged", name)
		}
	}
}
