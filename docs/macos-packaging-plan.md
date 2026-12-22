# macOS packaging plan (M7 follow-up)

Level 1 below is built: `packaging/macos` (2026-12-21). CI tests its
logic on Linux with stand-ins for the macOS tools
(`tools/macos-pkg/run.sh`), and builds, installs, updates and removes it
on a macOS 15 runner (`tools/macos-pkg/on-mac.sh`). A runner can't
enroll, so the packaged agent hasn't yet served a secret as
`_vaultagent`; the drill on the test Mac did, as `nobody`.
Levels 2 and 3 are plan only.

Nothing here is bought or signed up for. It says what a Mac install
needs, what works without an Apple Developer account, and what one
would add.

## What gets installed

| Path | What | Owner, mode |
|------|------|-------------|
| `/usr/local/libexec/openvault/vault-agent` | the agent | root:wheel 0755 |
| `/usr/local/libexec/openvault/vault-se-helper` | Secure Enclave helper (Swift) | root:wheel 0755 |
| `/usr/local/lib/libvaultclient.{dylib,a}`, `/usr/local/include/vaultclient.h` | client library | root:wheel 0644 |
| `/Library/LaunchDaemons/org.openvault.vault-agent.plist` | the launchd job | root:wheel 0644 |
| `/var/db/openvault-agent/` | state: enrollment, key blobs, `se-point` | root:wheel 0700 |
| `/var/run/vault-agent/` | the socket's directory (recreated at boot by the job) | root:vault-clients 0750 |
| group `vault-clients` | apps that may fetch | `dseditgroup -o create` |

The job runs `vault-agent ... -g vault-clients -u _vaultagent run` (the
state directory names the helper), with `KeepAlive` on and `RunAtLoad`. Enrollment
is a one-time `vault-agent ... enroll ID` as root (the code on stdin),
as in `tools/m7-mac`. A second, Mac-specific step: `/var/run` is
emptied at boot; the agent recreates `/var/run/vault-agent` with that
group and mode before it binds, so the job needs no wrapper.

Builds: `aarch64-apple-darwin` only. Every Mac with a Secure Enclave
that this fleet has is Apple silicon; an Intel Mac with a T2 chip
would need an `x86_64` build and a universal (`lipo`) binary, which
can wait until one turns up.

## Signing: three levels

1. **Ad-hoc signed, installed by script (works today, costs nothing).**
   `codesign -s - -o runtime` on both binaries; an install script run
   as root over ssh copies them, writes the plist, creates the group
   and the directories, and loads the job. This is exactly what ran on
   the test Mac. Gatekeeper only checks files carrying the quarantine
   attribute, which browsers and Mail add; files copied by `scp`,
   `curl` or a script don't get it, so nothing is blocked. The Secure
   Enclave needs no entitlement here: the keys live as
   `dataRepresentation` blobs in our own files, not in the keychain, so
   no keychain access group (and so no provisioning profile) is
   involved. Enough for our own Macs, installed by an admin.
2. **A `.pkg` built with `pkgbuild`/`productbuild` (Command Line Tools,
   free), unsigned.** Same files plus pre/postinstall scripts (group,
   directories, `launchctl bootstrap`). Handy for repeat installs, but
   an unsigned package that is downloaded gets quarantined, and macOS
   then refuses to open it with a double-click (it can still be
   installed with `sudo installer -pkg FILE -target /`). Only useful if
   it is copied, not downloaded.
3. **Developer ID signed and notarized (needs the Apple Developer
   Program, about $99 a year, in Daniel's name or the company's).**
   A "Developer ID Application" certificate signs the binaries with
   the hardened runtime and a secure timestamp; a "Developer ID
   Installer" certificate signs the `.pkg`; `xcrun notarytool submit
   --wait` sends it to Apple, and `xcrun stapler staple` attaches the
   ticket. Then a downloaded package installs with a double-click,
   on any Mac, with no warnings. Needed only if Macs outside our admin
   reach install it themselves, or if an MDM later pushes it (most MDMs
   want a signed package).

## Recommendation

Level 1 (built): an install script (`packaging/macos/install.sh`), the
plist, and the uninstall steps, all as the drill already did them, with
a signify-signed tarball like the other platforms once Daniel's release
key exists. Revisit level 3 only when one of these happens: an MDM
(which would also lift Macs from T3 to T1), Macs installed by people
other than an admin, or a request to distribute outside the company.
It needs Daniel's decision and a yearly fee, so it would come to him as
an ask then, not before.

## Before packaging, from the M7 report

- The privilege split (N74): the agent drops to `_vaultagent` once the
  Secure Enclave helper (root) and the socket are open. `install.sh`
  creates that user (hidden, no shell or home, on an ID from 301 to 450
  that no user or group has), and the job has `KeepAlive`: the agent stops if its helper exits.
- Recreating `/var/run/vault-agent` at boot (above): the agent now
  makes it itself before binding (root:vault-clients 0750), so the job
  needs no wrapper; checked on the test Mac 2026-12-15 (docs/m7-plan.md).
- After a reboot with nobody logged in: untested; the package's notes
  must say so until a restartable Mac confirms it.
