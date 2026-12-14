# M7 drill on a test Mac (headless)

Run by hand on the test Mac as a standard user whose sudo allows only
`launchctl`, `install`, `dseditgroup` and `rm` (the M7 test approval).
The vault side runs unprivileged in development mode on loopback; only
the agent and `vault-se-helper` run as root, under the launchd job
`org.openvault.vault-agent`. Made-up secrets only.

1. Build: `cargo build --release -p openvault-agent -p openvault-vaultd
   -p openvault-vaultctl -p openvault-client-ffi`, and
   `swiftc -O -o ~/m7/vault-se-helper helpers/macos-se/main.swift`.
2. `sh vault-up.sh`: test vault, policy, made-up secret, enrollment code
   (`~/m7/drill/id`, `code`), and the `fetch` client.
3. Put the enrollment ID into `enroll.plist`, then `sh root-setup.sh`:
   creates `vault-clients`, installs the agent and helper, enrolls
   through the Secure Enclave as root, prints the key fingerprint.
4. `sh run-agent.sh FINGERPRINT`: approves, starts the agent under
   launchd.
5. Checks (2026-12-14 results in docs/m7-plan.md): a user outside
   `vault-clients` is refused at the socket; after
   `dseditgroup -o edit -a USER -t user vault-clients`, a new session
   fetches; another executable is refused by the policy's app rule;
   `launchctl kickstart -k system/org.openvault.vault-agent` and fetch
   again; `vaultctl revoke ID` and the fetch is refused.
6. Clean up: `launchctl bootout`, remove the plist,
   `/usr/local/libexec/openvault`, `/var/db/openvault-agent`,
   `/var/run/vault-agent`, `/tmp/ov-agent.log`, `dseditgroup -o delete
   vault-clients`, and stop the vault and collector by their pid files.
