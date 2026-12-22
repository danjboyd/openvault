# Release signing

Releases are signed with signify(1) (OpenBSD's tool; `signify-openbsd` on
Debian). One file, `SHA256.sig`, holds a SHA256 list of every file in the
release with the signature over it.

| Script | Who runs it | What it does |
| --- | --- | --- |
| `sign.sh -s KEY.sec DIR` | the owner, on the machine that holds the key | lists every file in DIR and signs the list into `DIR/SHA256.sig` |
| `verify.sh -p KEY.pub DIR` | whoever installs | checks the signature, every listed file, and that DIR holds nothing unlisted |

The drill `sh tools/release-sign/run.sh` makes a throwaway key and shows
that a changed, added or missing file, another key, an edited list and a
line appended after the signature are all refused.

## The release key

The owner holds the release key; no agent or build host ever has the
secret half.

1. On a machine the owner controls, offline if possible:
   `signify -G -p openvault-release.pub -s openvault-release.sec -c "openvault release key"`.
   signify asks for a passphrase; use a strong one, kept apart from the key.
2. Keep `openvault-release.sec` off every networked host (removable media
   in a safe, with a second copy apart from the first).
3. Commit `openvault-release.pub` to this directory, and put its one-line
   value in the release notes and on a second channel (for example the
   owner reads it out to the second admin), so a changed key in the repo
   would be noticed.

## Making a release

1. Build each platform's files into one directory (packaging/README.md).
2. Copy that directory to the key's machine and run
   `sh packaging/release/sign.sh -s openvault-release.sec DIR`.
3. Publish DIR as it is, `SHA256.sig` included.

## Installing a release

    sh packaging/release/verify.sh -p openvault-release.pub DIR

Use the public key you already trust (from an earlier release or the
second channel), not one that arrived alongside the download. Install
only after it prints `files OK`.

On OpenBSD the same check is `signify -C -p openvault-release.pub -x SHA256.sig`
in DIR; verify.sh adds the refusal of unlisted files.
