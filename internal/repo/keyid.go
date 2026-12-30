package repo

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/juanfraherrero/keep-in-secret/internal/crypt"
	"github.com/juanfraherrero/keep-in-secret/internal/gitx"
)

// Key IDs (#8). Each group's current master key is named, in git, by
// .kis/keys/GROUP.id (crypt.KeyID of the key), and every file encrypted since
// v3 carries the ID of its key in its header. Comparing the two tells:
//
//   - a clone whose cached key is out of date (someone rotated it): it must
//     not encrypt or hand out that key, since removed partners still hold it;
//   - a stored file encrypted with a key that is no longer current (committed
//     from such a clone, or merged in from a branch made before a rotation).
//
// Repositories made before key IDs have no .id files and v1/v2 files without
// IDs: nothing is compared there until the next rotation writes them.

// ErrStaleKey matches a StaleKeyError.
var ErrStaleKey = errors.New("this clone's key is out of date: the key was rotated; run `kis unlock`")

// StaleKeyError is a cached group key that is no longer the group's current key.
type StaleKeyError struct{ Group string }

func (e StaleKeyError) Error() string {
	if e.Group == crypt.DefaultGroup {
		return "this clone's repository key is out of date: the key was rotated (someone ran kis remove or kis rotate); run `kis unlock`"
	}
	return fmt.Sprintf("this clone's key for group %s is out of date: the key was rotated (someone ran kis remove or kis rotate); run `kis unlock`", e.Group)
}

func (e StaleKeyError) Is(target error) bool { return target == ErrStaleKey }

var keyIDPattern = regexp.MustCompile(`^[0-9a-f]{16}$`)

func keyIDFile(group string) string { return keysDir + "/" + group + ".id" }

// CommittedKeyID returns the current key ID of group as recorded at rev: ""
// for the working tree, ":" for the index, or a commit. It is "" when the
// repository has no ID for that group (made before key IDs).
func (r *Repo) CommittedKeyID(group, rev string) (string, error) {
	var data []byte
	var err error
	switch rev {
	case "":
		data, err = os.ReadFile(r.path(keyIDFile(group)))
		if os.IsNotExist(err) {
			return "", nil
		}
	default:
		spec := rev + ":" + keyIDFile(group)
		if rev == ":" {
			spec = ":" + keyIDFile(group)
		}
		if _, e := gitx.Run(r.Root, "cat-file", "-e", spec); e != nil {
			return "", nil
		}
		data, err = gitx.RunInput(r.Root, nil, "cat-file", "blob", spec)
	}
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(string(data))
	if !keyIDPattern.MatchString(id) {
		return "", fmt.Errorf("%s is damaged (a merge conflict?): restore it from git history, or keep one side's version", keyIDFile(group))
	}
	return id, nil
}

// writeKeyID records k as group's current key in the working tree; the
// command that made the key stages it with the rest of .kis/.
func (r *Repo) writeKeyID(group string, k []byte) error {
	return r.writeFile(keyIDFile(group), []byte(crypt.KeyID(k)+"\n"), 0o644)
}

// UseNewKey caches a key kis just made for group (kis init, a new group, a
// rotation) and records it as the group's current key.
func (r *Repo) UseNewKey(group string, k []byte) error {
	if err := r.SaveGroupKey(group, k); err != nil {
		return err
	}
	return r.writeKeyID(group, k)
}

// cachedKey reads a group's cached key without checking that it is current.
func (r *Repo) cachedKey(group string) ([]byte, error) {
	k, err := os.ReadFile(r.cachePath(group))
	if err != nil {
		return nil, err
	}
	if len(k) != crypt.KeySize {
		return nil, errors.New("corrupted key cache: run `kis unlock` again")
	}
	return k, nil
}

// StaleGroups lists the groups whose cached key is not the current one.
func (r *Repo) StaleGroups() []string {
	var out []string
	for _, g := range r.Groups() {
		if _, err := r.GroupKey(g); errors.Is(err, ErrStaleKey) {
			out = append(out, g)
		}
	}
	return out
}

// Retired keys: when a cached key is replaced (unlock after a rotation, or
// your own rotation), it moves to .git/kis/retired/KEYID. They let this clone
// still read files encrypted with them (a branch made before the rotation)
// and re-encrypt those files with the current key. They never encrypt.

func (r *Repo) retiredDir() string { return filepath.Join(r.GitDir, "kis", "retired") }

func (r *Repo) retire(k []byte) error {
	if err := os.MkdirAll(r.retiredDir(), 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(r.retiredDir(), crypt.KeyID(k)), k, 0o600)
}

// KeyForID returns the key that decrypts a file of group whose header names
// keyID: the cached key when its ID matches, otherwise a retired key. A file
// without a key ID (v1/v2) gets the cached key as it is.
func (r *Repo) KeyForID(group, keyID string) ([]byte, error) {
	cur, err := r.cachedKey(group)
	if keyID == "" || (err == nil && crypt.KeyID(cur) == keyID) {
		if os.IsNotExist(err) {
			return nil, ErrLocked
		}
		return cur, err
	}
	k, rerr := os.ReadFile(filepath.Join(r.retiredDir(), keyID))
	if rerr == nil && len(k) == crypt.KeySize && crypt.KeyID(k) == keyID {
		return k, nil
	}
	if os.IsNotExist(err) {
		return nil, ErrLocked // no key for this group at all
	}
	return nil, crypt.ErrUnknownKey
}

// CipherFor returns the cipher that decrypts data, chosen by its header.
func (r *Repo) CipherFor(data []byte) (*crypt.Cipher, error) {
	group, keyID, ok := crypt.HeaderOf(data)
	if !ok {
		return nil, crypt.ErrNotEncrypted
	}
	k, err := r.KeyForID(group, keyID)
	if err != nil {
		return nil, err
	}
	return crypt.NewGroup(k, group)
}

// ReplaceCachedKeys makes masters the cached keys (kis unlock). Every key
// cached before is retired, and groups missing from masters (you were removed
// from them) no longer have a current key here.
func (r *Repo) ReplaceCachedKeys(masters map[string][]byte) error {
	current := []string{r.cachePath(crypt.DefaultGroup)}
	if entries, err := os.ReadDir(filepath.Join(r.GitDir, "kis", "groups")); err == nil {
		for _, e := range entries {
			current = append(current, filepath.Join(r.GitDir, "kis", "groups", e.Name()))
		}
	}
	for _, p := range current {
		if k, err := os.ReadFile(p); err == nil && len(k) == crypt.KeySize {
			if err := r.retire(k); err != nil {
				return err
			}
		}
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	for g, k := range masters {
		if err := r.SaveGroupKey(g, k); err != nil {
			return err
		}
	}
	return nil
}

// OldKeySecrets returns the tracked secrets among paths whose blob at rev
// (":" for the index) is encrypted with a key other than its group's current
// key recorded at the same rev. Files and groups without key IDs are skipped.
func (r *Repo) OldKeySecrets(paths []string, rev string) ([]string, error) {
	ids := map[string]string{}
	var bad []string
	for _, p := range paths {
		spec := rev + ":" + p
		if rev == ":" {
			spec = ":" + p
		}
		blob, err := gitx.RunInput(r.Root, nil, "cat-file", "blob", spec)
		if err != nil {
			continue
		}
		group, keyID, ok := crypt.HeaderOf(blob)
		if !ok || keyID == "" {
			continue
		}
		want, seen := ids[group]
		if !seen {
			if want, err = r.CommittedKeyID(group, rev); err != nil {
				return nil, err
			}
			ids[group] = want
		}
		if want != "" && want != keyID {
			bad = append(bad, p)
		}
	}
	return bad, nil
}

// StagedOldKey lists the secrets the next commit would newly store with an
// old key. It checks every secret in the index, not only the staged changes:
// after a merge, a file from the branch is already in HEAD, yet the merge
// commit pairs it with the other side's newer key. A file HEAD already
// stores the same way is left out, so one bad file on main doesn't block
// every commit; kis status still reports it.
func (r *Repo) StagedOldKey() ([]string, error) {
	secrets, err := r.IndexedSecrets()
	if err != nil {
		return nil, err
	}
	old, err := r.OldKeySecrets(secrets, ":")
	if err != nil || len(old) == 0 || !r.revExists("HEAD") {
		return old, err
	}
	inHead, err := r.OldKeySecrets(old, "HEAD")
	if err != nil {
		return nil, err
	}
	var introduced []string
	for _, p := range old {
		if slices.Contains(inHead, p) && r.sameBlob(":"+p, "HEAD:"+p) {
			continue
		}
		introduced = append(introduced, p)
	}
	return introduced, nil
}

func (r *Repo) sameBlob(a, b string) bool {
	x, errA := r.Git("rev-parse", "--verify", "--quiet", a)
	y, errB := r.Git("rev-parse", "--verify", "--quiet", b)
	return errA == nil && errB == nil && x == y
}

// Unmerged lists the paths with an unresolved merge conflict.
func (r *Repo) Unmerged() ([]string, error) {
	out, err := gitx.RunInput(r.Root, nil, "ls-files", "-z", "--unmerged")
	if err != nil {
		return nil, err
	}
	var paths []string
	seen := map[string]bool{}
	for _, e := range gitx.SplitZ(out) {
		// "<mode> <object> <stage>\t<path>"
		if i := strings.IndexByte(e, '\t'); i >= 0 && !seen[e[i+1:]] {
			seen[e[i+1:]] = true
			paths = append(paths, e[i+1:])
		}
	}
	return paths, nil
}

// ReencryptIndex re-encrypts the index entries of paths with their group's
// current key, leaving the working copies alone (an uncommitted edit there is
// not staged). It needs the key that encrypted each entry: the current one or
// a retired one. Paths it can't open are returned in cannot.
// StagedPlain reads what the index stores for each path, as plaintext: a
// blob is decrypted with the key that made it, a plaintext one (staged while
// the filter was missing) is taken as is. Call it before a group's key
// changes: v1/v2 blobs name no key and open with the current one (#57).
func (r *Repo) StagedPlain(paths []string) (map[string][]byte, error) {
	out := map[string][]byte{}
	for _, p := range paths {
		blob, err := gitx.RunInput(r.Root, nil, "cat-file", "blob", ":"+p)
		if err != nil {
			return nil, fmt.Errorf("can't read the staged %s (an unresolved merge conflict?): %w", p, err)
		}
		if !crypt.IsEncrypted(blob) {
			out[p] = blob
			continue
		}
		c, err := r.CipherFor(blob)
		if err == nil {
			out[p], err = c.Decrypt(blob)
		}
		if err != nil {
			return nil, fmt.Errorf("can't decrypt the staged %s: it is encrypted with a key this clone doesn't have; run `kis unlock` first", p)
		}
	}
	return out, nil
}

// StageEncrypted stores each plaintext in the index, encrypted with its
// group's current key. Working copies are not touched: an edit not staged
// stays that way (#57).
func (r *Repo) StageEncrypted(group string, plain map[string][]byte) error {
	c, err := r.Cipher(group)
	if err != nil {
		return err
	}
	for p, data := range plain {
		if err := r.stageBlob(p, c.Encrypt(data)); err != nil {
			return err
		}
	}
	return nil
}

// stageBlob writes data as path's staged content, keeping the entry's mode.
func (r *Repo) stageBlob(p string, data []byte) error {
	entry, err := r.Git("ls-files", "-s", "--", p)
	if err != nil {
		return err
	}
	mode, _, _ := strings.Cut(entry, " ")
	sha, err := gitx.RunInput(r.Root, data, "hash-object", "-w", "--stdin", "--no-filters")
	if err != nil {
		return err
	}
	_, err = r.Git("update-index", "--cacheinfo", mode+","+strings.TrimSpace(string(sha))+","+p)
	return err
}

func (r *Repo) ReencryptIndex(paths []string) (done, cannot []string, err error) {
	for _, p := range paths {
		blob, err := gitx.RunInput(r.Root, nil, "cat-file", "blob", ":"+p)
		if err != nil {
			return done, cannot, err
		}
		old, err := r.CipherFor(blob)
		if err != nil {
			cannot = append(cannot, p)
			continue
		}
		plain, err := old.Decrypt(blob)
		if err != nil {
			cannot = append(cannot, p)
			continue
		}
		group, _, _ := crypt.HeaderOf(blob)
		cur, err := r.Cipher(group)
		if err != nil {
			return done, cannot, err
		}
		if err := r.stageBlob(p, cur.Encrypt(plain)); err != nil {
			return done, cannot, err
		}
		done = append(done, p)
	}
	return done, cannot, nil
}
