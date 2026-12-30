# Behaviour review: progress

We review every kis command one at a time: the basic path first, then each
flag, and how much complexity it adds. Each finding becomes a test scenario
(see "How to test" in [CLAUDE.md](../CLAUDE.md)), then either a fix, an
issue, or a documented decision. Done items are crossed out.

Started 2026-11-25. Last updated 2026-12-27.

## Commands

1. ~~`kis init`~~: identity selection, `--identity`, `KIS_PRIVATE_KEY`,
   `github:USER`, groups, names, presets, `.gitignore`/`.gitencrypt` sync,
   `.env*.local`, plaintext already in HEAD, ECDSA keys. `--ssh` removed.
2. ~~`kis keygen`~~: `--force` never deletes an older backup without asking
   (#31).
3. ~~`kis add`~~: wrong arguments (#32), "replaced the keys of NAME" (#33),
   `--group` takes one group (#34), `--force` skips groups you can't open and
   `github:USER` times out (#35).
4. ~~`kis unlock`~~: reviewed and fixed (below).
5. ~~`kis pubkey`~~: reviewed and fixed (below).
6. ~~`kis remove`~~: reviewed and fixed (below).
7. `kis rotate`
8. `kis lock`
9. `kis status`
10. `kis sync`
11. `kis version`
12. The git plumbing kis installs: `clean`/`smudge` filters, merge driver,
    pre-commit and pre-merge-commit hooks.

## `kis unlock` findings

1. ~~Stale key after a rotation: a partner who doesn't re-run `kis unlock`
   keeps encrypting with the retired key, which the removed partner can
   read~~. Fixed with a key ID per group (#8, PR #50, released in v0.4.0).
   Scenarios `stale_key_*.txtar` and `key_id_legacy.txtar`.
2. ~~One damaged `.kis/keys/*.age` file blocks unlock for everyone whose name
   sorts after it, and the error doesn't name it~~ (#39). Fixed: damaged files
   are skipped and named with their repair (`kis add NAME --force`).
3. ~~Unlock brings back a secret deleted from disk without staging the
   deletion (#43)~~. Decision: not a bug to guard. Nothing is lost or leaked,
   and the behaviour is pinned by `deleted_tracked_secret.txtar`. Documented
   in troubleshooting; #43 closed.
4. ~~Unlock without access sets git up and refuses plaintext commits~~:
   correct, covered by `keyless_clone.txtar`.
5. ~~Every command finds your key through `keys.Resolve`~~: confirmed.
   Cosmetic: `noteOtherIdentity` (keygen) reads the environment variables
   itself.
6. ~~During a merge with a conflict on `.env`, `kis status` lists `.env`
   once per conflict stage and says "safe to push: yes"~~. Fixed with #8: it
   is listed once, as a conflict, and fails `--check`.

## `kis pubkey` findings

1. ~~A stale `~/.ssh/id_ed25519.pub` decides the public key: `kis init` wraps
   the repository key for the `.pub`'s key, so the owner's other clones
   can't unlock and the `.pub`'s owner can~~ (#36). Fixed: the public key
   comes from the private key; a matching `.pub` keeps its comment. Recovery
   for repositories made before the fix is in troubleshooting, tested by
   `stale_pub_recover.txtar`.
2. ~~`kis pubkey` exits 0 with no usable key, and writes warnings to
   stdout~~ (#55).
3. ~~An ECDSA key is printed as usable~~ (#55).
4. ~~An encrypted PEM key without `.pub` is called corrupted~~ (#55).

## `kis remove` findings

1. ~~`--force` staged uncommitted edits to secrets, which then went out with
   the "commit and push"~~ (#57). Fixed: the rotation re-encrypts what git
   stores, so edits stay unstaged and `--force` is no longer needed (kept as
   a no-op). Same in `kis rotate`.
2. ~~`--no-rotate` promised a new key~~ (#58).
3. ~~A locked clone said "you are not in group default"~~ (#58).
4. ~~Removing yourself didn't say this clone keeps the new key~~ (#58).

## Loose ends

- `kis add --identity`: confusing; left as it is for now.
- `kis add NAME NEW_KEY --force`: one line saying that if the old key
  leaked, run `kis rotate`. Not done.
- ~~Testing method written into CLAUDE.md ("How to test")~~.
