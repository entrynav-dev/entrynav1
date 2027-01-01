# Security / secrets

This repository intentionally contains no:

- L3 private key material or key files,
- vehicle root SSH password,
- VIN, chassis or other vehicle identifiers,
- BMW firmware / SWFL / UBI / UBIFS images,
- private SSH host keys.

The CLI reads the L3 key from a path you supply (keep it outside the repository) and asks for
the SSH password with `getpass` (not stored). Optional `ENTRYNAV1_SSH_PASSWORD` or
`--password-file` are local conveniences; do not commit them. SSH Exploiter can optionally
load a local `entrynav1.ini`, which may contain L3/L4 numeric key values (or paths) and the
SSH password. That INI is in `.gitignore`; only the placeholder `entrynav1.example.ini` is
committed. `.gitignore` also excludes the common key/password/firmware names.

By default SSH Exploiter derives the L3/L4 RSA keys in memory for the HU's BTLD from the
user-selected PSdZData security files and the E-Sys `resource.jar` logo passphrase. If it
is given an INI with both keys, it uses those values instead and does not need the PSdZData
security files or E-Sys; a SWFL-only folder plus such an INI is a supported read-only source
combination. It reads the root crypt hash from the stock EVFS and checks the password with
`passlib` before enabling any patch/flash. It does not write key values or the password to
logs or into the repository.

The integrated pipeline always saves the UDS coding blocks read from the HU under
`<work_dir>/coding_backups/`; **Restore coding afterwards** controls whether they are written
back. Coding data is vehicle-specific and may contain configuration details; keep those JSON
backups private and never commit or post them. They contain no password, but they are not
redacted.

The fork's separate complete backup (`[coding] keys`, `[coding] backup_dir`) saves NCD/CPS,
the six reconstructed `/coding` files, F101/F15A metadata and a manifest with `0700`
directories and `0600` files. It contains the VIN and vehicle coding and is required before a
`130.026.001` unlock. Keep it out of Git and copy it to encrypted off-device storage. The
coding-key JSON is private key material; configure its path in the local INI or
`F31_CODING_KEYS`.

At the first patched-EVFS root window, before the root script writes `04 86`, the original
`/var/opt/firewall/switch` state (exact bytes/mode or absent) is saved in a private JSON
snapshot under `switch_backup_dir`. This snapshot contains a VIN hash. It never contains the
root password or debug-manager bytes. A rerun reuses only a VIN-matched saved snapshot and
refuses ambiguous different originals. `restore-switch` normally ends debug SSH at the next
boot.

For automation, the password is passed to the local PuTTY `plink.exe`/`pscp.exe` process via
its `-pw` option, so it is visible to a local process-list viewer while a command runs. It is
not written to a file by this tool. If that is a concern, run the tool on a single-user bench
PC. On a hardened system, use a local PuTTY session with Pageant/auth instead of the password
options after modifying the wrapper.

The fork's additional complete-backup gate, voltage gate, switch snapshots and the opt-in
`--restore-switch` finalization are covered by offline tests only; the complete `/coding`
restore wrapper has not been run end-to-end on a vehicle. Upstream reports the integrated
stock-SWFL/coding/SVK pipeline live-verified on the bench. The switch snapshot is private
vehicle state; keep it out of issues and logs. Do not post your `l3_*.py`, `coding_keys.json`,
passwords, full SVK dumps, complete coding backups, switch snapshots, VIN-coded diagnostic
logs or BMW firmware in issues. SVK inventories and error messages are usually enough for
support.
