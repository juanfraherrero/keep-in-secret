// Package keys handles personal identities (age or SSH private keys),
// recipients (their public halves) and wrapping the repository master key
// for each recipient with age.
package keys

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"filippo.io/age"
	"filippo.io/age/agessh"
	"filippo.io/age/armor"
	"golang.org/x/crypto/ssh"
)

const (
	TypeAge = "age"
	TypeSSH = "ssh"
)

// ConfigDir is where kis keeps the user's own age identity.
func ConfigDir() string {
	if runtime.GOOS == "windows" {
		if d := os.Getenv("APPDATA"); d != "" {
			return filepath.Join(d, "kis")
		}
	}
	if d := os.Getenv("XDG_CONFIG_HOME"); d != "" {
		return filepath.Join(d, "kis")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "kis")
}

func DefaultAgeIdentityPath() string { return filepath.Join(ConfigDir(), "identity") }

func sshDir() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".ssh")
}

func detectType(path string) string {
	data, err := os.ReadFile(path)
	if err == nil && bytes.Contains(data, []byte("AGE-SECRET-KEY-")) {
		return TypeAge
	}
	return TypeSSH
}

// Generate creates a new age identity at path and returns its public key.
func Generate(path string) (string, error) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	pub := id.Recipient().String()
	content := fmt.Sprintf("# created: %s\n# public key: %s\n%s\n", time.Now().Format(time.RFC3339), pub, id.String())
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if _, err := f.WriteString(content); err != nil {
		return "", err
	}
	return pub, nil
}

func parsePrivateKey(data []byte) (age.Identity, string, error) {
	if bytes.Contains(data, []byte("AGE-SECRET-KEY-")) {
		ids, err := age.ParseIdentities(bytes.NewReader(data))
		if err != nil {
			return nil, "", err
		}
		x, ok := ids[0].(*age.X25519Identity)
		if !ok {
			return nil, "", errors.New("unsupported age identity")
		}
		return x, x.Recipient().String(), nil
	}
	signer, err := ssh.ParsePrivateKey(data)
	if err != nil {
		var missing *ssh.PassphraseMissingError
		if errors.As(err, &missing) {
			return nil, "", errors.New("passphrase-protected SSH keys can't be used here, nothing can type the passphrase; use an age key (kis add NAME --new-key) or an SSH key without a passphrase")
		}
		return nil, "", errors.New("not an age or SSH private key")
	}
	id, err := agessh.ParseIdentity(data)
	if err != nil {
		return nil, "", err
	}
	return id, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))), nil
}

// NewIdentity creates an age key pair in memory, for a partner whose private
// key lives somewhere else (a CI secret) and never on this disk.
func NewIdentity() (secret, pub string, err error) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		return "", "", err
	}
	return id.String(), id.Recipient().String(), nil
}

// ErrUnreadableKey is a key file that exists but is neither an age nor an SSH
// private key kis can read: usually corrupted, truncated or another format.
var ErrUnreadableKey = errors.New("it can't be opened as an age or SSH private key: check that the file isn't corrupted")

// unreadable explains why the file at path can't be used as a private key.
func unreadable(path string, data []byte) error {
	for _, l := range splitLines(string(data)) {
		if _, err := ParseRecipient(l); err == nil {
			return fmt.Errorf("%s is a public key; pass the private key file instead", path)
		}
		break
	}
	return fmt.Errorf("found a key file at %s, but %w", path, ErrUnreadableKey)
}

// PublicKey returns the public key (recipient string) for a private key
// file, as kis uses it. An SSH key's comes from the private key itself, never
// from a PATH.pub that may be stale (#36): PATH.pub is used only when it
// matches, to keep its comment, or for an encrypted key in the old PEM
// format, which doesn't contain its public key. A key type kis can't use is
// an error.
func PublicKey(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	if bytes.Contains(data, []byte("AGE-SECRET-KEY-")) {
		ids, err := age.ParseIdentities(bytes.NewReader(data))
		if err != nil {
			return "", unreadable(path, data)
		}
		if x, ok := ids[0].(*age.X25519Identity); ok {
			return x.Recipient().String(), nil
		}
		return "", fmt.Errorf("%s: unsupported age identity", path)
	}
	derived, err := sshPublicKey(path, data)
	if err != nil {
		return "", err
	}
	file := pubFileLine(path)
	pub := derived
	switch {
	case derived == "" && file == "":
		return "", fmt.Errorf("%s is passphrase-protected in the old PEM format, which doesn't include its public key: kis needs %s.pub next to it", path, path)
	case derived == "":
		pub = file
	case file != "" && sameKey(file, derived):
		pub = file
	}
	if _, err := ParseRecipient(pub); err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	return pub, nil
}

// MismatchedPubFile returns PATH.pub when it exists and doesn't belong to
// the private key at path (so PublicKey ignored it), and "" otherwise,
// including when the private key's public half can't be read.
func MismatchedPubFile(path string) string {
	data, err := os.ReadFile(path)
	if err != nil || bytes.Contains(data, []byte("AGE-SECRET-KEY-")) {
		return ""
	}
	derived, err := sshPublicKey(path, data)
	if err != nil || derived == "" {
		return ""
	}
	if _, err := os.Stat(path + ".pub"); err != nil {
		return ""
	}
	if file := pubFileLine(path); !sameKey(file, derived) {
		return path + ".pub"
	}
	return ""
}

// sshPublicKey reads the public half out of an SSH private key, without a
// passphrase. It returns "" for an encrypted key in the old PEM format,
// which doesn't contain it.
func sshPublicKey(path string, data []byte) (string, error) {
	signer, err := ssh.ParsePrivateKey(data)
	if err == nil {
		return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))), nil
	}
	var missing *ssh.PassphraseMissingError
	if !errors.As(err, &missing) {
		return "", unreadable(path, data)
	}
	if missing.PublicKey == nil {
		return "", nil
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(missing.PublicKey))), nil
}

// pubFileLine is the first line of PATH.pub, or "" when there is none.
func pubFileLine(path string) string {
	data, err := os.ReadFile(path + ".pub")
	if err != nil {
		return ""
	}
	for _, l := range splitLines(string(data)) {
		if l = strings.TrimSpace(l); l != "" {
			return l
		}
	}
	return ""
}

// sameKey compares two public key lines by type and key, ignoring comments.
func sameKey(a, b string) bool {
	fa, fb := strings.Fields(a), strings.Fields(b)
	return len(fa) >= 2 && len(fb) >= 2 && fa[0] == fb[0] && fa[1] == fb[1]
}

// LoadIdentity parses a private key file. Passphrase-protected SSH keys only
// call passphrase when they are actually needed to decrypt.
func LoadIdentity(path string, passphrase func() ([]byte, error)) (age.Identity, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if bytes.Contains(data, []byte("AGE-SECRET-KEY-")) {
		ids, err := age.ParseIdentities(bytes.NewReader(data))
		if err != nil {
			return nil, unreadable(path, data)
		}
		return ids[0], nil
	}
	id, err := agessh.ParseIdentity(data)
	if err == nil {
		return id, nil
	}
	var missing *ssh.PassphraseMissingError
	if !errors.As(err, &missing) {
		// A valid SSH key of a type age can't use (ECDSA…) keeps its own error.
		if _, perr := ssh.ParsePrivateKey(data); perr != nil && !errors.As(perr, &missing) {
			return nil, unreadable(path, data)
		}
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	pub := missing.PublicKey
	if pub == nil {
		pubData, err := os.ReadFile(path + ".pub")
		if err != nil {
			return nil, fmt.Errorf("%s is passphrase-protected and %s.pub is missing", path, path)
		}
		if pub, _, _, _, err = ssh.ParseAuthorizedKey(pubData); err != nil {
			return nil, fmt.Errorf("%s.pub: %w", path, err)
		}
	}
	return agessh.NewEncryptedSSHIdentity(pub, data, passphrase)
}

// ParseRecipient validates a public key string.
func ParseRecipient(s string) (age.Recipient, error) {
	s = strings.TrimSpace(s)
	switch {
	case strings.HasPrefix(s, "age1"):
		return age.ParseX25519Recipient(s)
	case strings.HasPrefix(s, "ssh-ed25519 "), strings.HasPrefix(s, "ssh-rsa "):
		return agessh.ParseRecipient(s)
	case strings.HasPrefix(s, "sk-"), strings.HasPrefix(s, "ecdsa-"), strings.HasPrefix(s, "ssh-dss "):
		return nil, fmt.Errorf("unsupported key type %q: use an ed25519 or RSA SSH key, or `kis keygen`", strings.Fields(s)[0])
	}
	return nil, fmt.Errorf("not a public key: %q", truncate(s))
}

// RecipientType classifies a public key string.
func RecipientType(s string) string {
	if strings.HasPrefix(s, "age1") {
		return TypeAge
	}
	return TypeSSH
}

// GitHubKeysURL is where `github:USER` public keys are fetched from.
// KIS_GITHUB_KEYS_URL overrides it (end-to-end tests use a local server).
var GitHubKeysURL = envOr("KIS_GITHUB_KEYS_URL", "https://github.com/%s.keys")

// GitHubTimeout bounds a github:USER lookup, so a bad network fails instead
// of hanging (coding agents can't tell a hang from slow work).
var GitHubTimeout = 15 * time.Second

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// ResolveRecipients expands a user-supplied key argument: a literal public
// key, "github:<user>", or a path to a file containing public keys.
func ResolveRecipients(arg string) ([]string, error) {
	var lines []string
	switch {
	case strings.HasPrefix(arg, "github:"):
		user := strings.TrimPrefix(arg, "github:")
		client := http.Client{Timeout: GitHubTimeout}
		resp, err := client.Get(fmt.Sprintf(GitHubKeysURL, user))
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return nil, fmt.Errorf("github:%s: no answer from GitHub after %s; check the network, or pass the key itself", user, GitHubTimeout)
			}
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("github user %q: %s", user, resp.Status)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return nil, err
		}
		for _, l := range splitLines(string(body)) {
			// Skip key types age cannot encrypt to (ecdsa, security keys).
			if _, err := ParseRecipient(l); err == nil {
				lines = append(lines, l)
			}
		}
		if len(lines) == 0 {
			return nil, fmt.Errorf("github user %q has no ed25519 or RSA SSH keys", user)
		}
		return lines, nil
	case looksLikeFile(arg):
		data, err := os.ReadFile(arg)
		if err != nil {
			return nil, err
		}
		if bytes.Contains(data, []byte("PRIVATE KEY")) || bytes.Contains(data, []byte("AGE-SECRET-KEY-")) {
			return nil, fmt.Errorf("%s is a private key; pass the public key instead", arg)
		}
		lines = splitLines(string(data))
	default:
		lines = []string{strings.TrimSpace(arg)}
	}
	for _, l := range lines {
		if _, err := ParseRecipient(l); err != nil {
			return nil, err
		}
	}
	if len(lines) == 0 {
		return nil, fmt.Errorf("no public keys in %q", arg)
	}
	return lines, nil
}

func looksLikeFile(arg string) bool {
	if strings.HasPrefix(arg, "age1") || strings.HasPrefix(arg, "ssh-") {
		return false
	}
	_, err := os.Stat(arg)
	return err == nil
}

func splitLines(s string) []string {
	var out []string
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}

// Wrap encrypts the master key to every recipient, ASCII-armored so the
// committed key files diff cleanly.
func Wrap(master []byte, recipients []string) ([]byte, error) {
	var rs []age.Recipient
	for _, s := range recipients {
		r, err := ParseRecipient(s)
		if err != nil {
			return nil, err
		}
		rs = append(rs, r)
	}
	var buf bytes.Buffer
	a := armor.NewWriter(&buf)
	w, err := age.Encrypt(a, rs...)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(master); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	if err := a.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Unwrap decrypts a wrapped master key with any of the identities.
func Unwrap(wrapped []byte, identities ...age.Identity) ([]byte, error) {
	r, err := age.Decrypt(armor.NewReader(bytes.NewReader(wrapped)), identities...)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

// Damaged reports whether wrapped isn't a valid age file at all, as opposed
// to one that only doesn't open with the keys at hand: tried with a key
// that can match nothing, a valid file reports no match, a damaged one a
// parse error.
func Damaged(wrapped []byte) bool {
	probe, err := age.GenerateX25519Identity()
	if err != nil {
		return false
	}
	_, err = Unwrap(wrapped, probe)
	var noMatch *age.NoIdentityMatchError
	return !errors.As(err, &noMatch)
}

func truncate(s string) string {
	if len(s) > 40 {
		return s[:40] + "…"
	}
	return s
}
