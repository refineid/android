# refineid-android

Android app and RAPP reader for national electronic identity cards.

## Hard stops (zero exceptions)

- **No credential transport:** PIN1, PIN2, PUK, and CAN never travel over
  any network (including RAPP; hosts use protected authentication path).
  Personal card CAN lives only in the Android Keystore-backed
  `PrimedCanStore` ([credential-custody.md](https://github.com/refineid/core/blob/main/Documentation/security/credential-custody.md)).
- **Never spend the last attempt:** PIN1, PIN2, PUK and activation codes
  follow Core's [retry floor](https://github.com/refineid/core/blob/main/Documentation/security/credential-custody.md#retry-floor-never-spend-the-last-try).
  Check the counter of the credential being presented. Refuse one try
  left or an unreadable counter. Preserve recovery with a separate PUK.
- **Zero credential logging:** never log or format PIN1, PIN2, PUK, CAN,
  candidate lengths, non-digit bytes, or offsets anywhere. Debug error
  sink reports type/case names only (failed RAPP sessions may name the
  paired device label and transport; USB readers by VID/PID only;
  `verifyDebugTraceParameters` enforces signatures). Release builds emit
  no logs, no telemetry, and restrict `INTERNET` to RAPP, in-app browser
  auth, TSA, OCSP/CRL, and EU/Finnish trusted lists.
- **Public repo:** never put credentials, personal data, card/device
  serials, network addresses, APDU dumps, private paths, or private repo
  names in commits, PRs, issues, logs, screenshots, or fixtures. Generate
  test keys/certs ephemerally (`TestCertificates`); never commit static
  CA/key bytes.
- **No wildcard server binds:** never bind a listening socket to `0.0.0.0`
  or `::` (or omit the bind address on `ServerSocket`) in tests or
  production code unless there is a documented LAN/mDNS requirement;
  default to loopback (`127.0.0.1` / `InetAddress.getLoopbackAddress()`).
- **No gate bypass:** enable hooks once (`Scripts/install-hooks.sh` /
  `Scripts/bootstrap-macos.sh`); never `--no-verify` or weaken checks.

## Product and engineering

- **Product:** in-app browser auth on stock Android + RAPP reader. Terse
  UI, no confirmation dialogs, no recovery buttons, red/orange for errors
  only (`refineid-apple` is the UX reference). Keep Android framework
  types out of protocol logic; disable backup and screen capture on
  sensitive screens.
- **Types, STPA & no backwards compat:** follow `refineid-core`
  [refinement-types.md](https://github.com/refineid/core/blob/main/Documentation/policy/refinement-types.md)
  (no magic numbers), size STPA to the change, and delete replaced
  code/APIs in the same change. Remove at least one existing lint exception
  per feature while any remain. Keep the numeric checks free of exceptions
  across every Kotlin source set and the native Rust crates.
- **Build & toolchain:** run Gradle via `Scripts/gradle.sh` (never bare
  `./gradlew`; see [build-environment.md](doc/process/build-environment.md)).
  Warnings are errors (`./gradlew check`). Rust stays on `stable`;
  `refineid-core` git deps track `main`. ASCII-only in source/fixtures.
  Run `Scripts/audit-dependencies.sh` when changing Gradle/Cargo deps or
  preparing a release.
- **Specs & comments:** verify against primary specs (cite sources);
  hardware claims require real-device observation. Source comments
  describe present behavior only.

## Workflow, review, and install

- **Roles, issues & review:** follow
  [working-method.md](https://github.com/refineid/core/blob/main/Documentation/policy/working-method.md)
  and
  [Core's review procedure](https://github.com/refineid/core/blob/main/.agents/skills/deep-code-review/SKILL.md).
  Only the front agent writes to the issue tracker (judgment call, not a
  reflex; search open issues first; discuss ambiguous findings with the
  owner or file clear out-of-scope defects directly).
- **Commits & integration:** follow
  [working-method.md](https://github.com/refineid/core/blob/main/Documentation/policy/working-method.md#commits-branching-and-integration)
  for direct commits to a clean, fast-forwarded `main` vs. worktrees
  under `../wt/refineid-android-<topic>` (never under `/tmp`;
  [agent-worktrees.md](doc/process/agent-worktrees.md)). Imperative
  commits, no attribution trailers, yearless `Copyright Petri Koistinen`
  on new and touched files (Apache-2.0; enforced on commit, push, and CI
  by `tools/touched-files-gate.py`). Front agent runs
  `Scripts/agent-housekeeping.sh --clean` before/after write tasks,
  opens PRs for worktree changes, squash-merges once hooks, required
  review, and any hardware acceptance pass, and fast-forwards clean
  `main`.
- **Device install:** after app/UI changes, install the debug build over
  Wi-Fi with `Scripts/install-device.sh` ([test-devices.md](doc/process/test-devices.md)).
