package keys

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// authorized is pub's one-line form, without a comment.
func authorized(t *testing.T, pub any) string {
	t.Helper()
	p, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(p)))
}

func writeFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

// otherPub is the public key of a key nobody here holds.
func otherPub(t *testing.T) string {
	pk, _, _ := ed25519.GenerateKey(rand.Reader)
	return authorized(t, pk) + " other@elsewhere"
}

// Issue #36: a .pub that doesn't belong to the private key is ignored, and
// reported by MismatchedPubFile.
func TestPublicKeyIgnoresStalePub(t *testing.T) {
	path, real := writeSSHKey(t, t.TempDir())
	writeFile(t, path+".pub", otherPub(t)+"\n")

	got, err := PublicKey(path)
	if err != nil || got != real {
		t.Fatalf("PublicKey = %q, %v; want the private key's %q", got, err, real)
	}
	if m := MismatchedPubFile(path); m != path+".pub" {
		t.Fatalf("MismatchedPubFile = %q, want %q", m, path+".pub")
	}
}

// A matching .pub is used as written, so its comment is kept.
func TestPublicKeyKeepsMatchingComment(t *testing.T) {
	path, real := writeSSHKey(t, t.TempDir())
	writeFile(t, path+".pub", real+" me@laptop\r\n")

	got, err := PublicKey(path)
	if err != nil || got != real+" me@laptop" {
		t.Fatalf("PublicKey = %q, %v; want the .pub line with its comment", got, err)
	}
	if m := MismatchedPubFile(path); m != "" {
		t.Fatalf("MismatchedPubFile = %q for a matching .pub", m)
	}
}

// Issue #36: a passphrase-protected OpenSSH key carries its public half, so
// a stale .pub loses there too, and no passphrase is needed.
func TestPublicKeyEncryptedOpenSSHIgnoresStalePub(t *testing.T) {
	pk, sk, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKeyWithPassphrase(sk, "", []byte("s3cret"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "id_ed25519")
	writeFile(t, path, string(pem.EncodeToMemory(block)))
	writeFile(t, path+".pub", otherPub(t)+"\n")

	if got, err := PublicKey(path); err != nil || got != authorized(t, pk) {
		t.Fatalf("PublicKey = %q, %v; want the private key's", got, err)
	}
	if MismatchedPubFile(path) == "" {
		t.Fatal("a stale .pub next to an encrypted OpenSSH key isn't reported")
	}
}

// An encrypted key in the old PEM format has no public half: the .pub is
// the only source, and without it the error says so (not "corrupted").
func TestPublicKeyEncryptedPEM(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	block, err := x509.EncryptPEMBlock(rand.Reader, "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(k), []byte("s3cret"), x509.PEMCipherAES128)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "id_rsa")
	writeFile(t, path, string(pem.EncodeToMemory(block)))

	_, err = PublicKey(path)
	if err == nil || !strings.Contains(err.Error(), "passphrase") || !strings.Contains(err.Error(), "id_rsa.pub") || strings.Contains(err.Error(), "corrupted") {
		t.Fatalf("without .pub: %v; want an error naming the passphrase and id_rsa.pub", err)
	}

	pub := authorized(t, &k.PublicKey) + " me@laptop"
	writeFile(t, path+".pub", pub+"\n")
	if got, err := PublicKey(path); err != nil || got != pub {
		t.Fatalf("with .pub: %q, %v; want %q", got, err, pub)
	}
	if m := MismatchedPubFile(path); m != "" {
		t.Fatalf("MismatchedPubFile = %q: an encrypted PEM key can't be checked", m)
	}
}

// A key type kis can't use is refused, not returned as a usable key.
func TestPublicKeyRefusesUnsupportedType(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	block, err := ssh.MarshalPrivateKey(k, "")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "id_ecdsa")
	writeFile(t, path, string(pem.EncodeToMemory(block)))
	writeFile(t, path+".pub", authorized(t, &k.PublicKey)+"\n")

	if got, err := PublicKey(path); err == nil || !strings.Contains(err.Error(), "unsupported key type") {
		t.Fatalf("PublicKey = %q, %v; want an unsupported key type error", got, err)
	}
}
