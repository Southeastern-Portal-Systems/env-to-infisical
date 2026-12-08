# env-to-infisical

Move the secrets in a local `.env` file into [Infisical](https://infisical.com/),
prove that the application receives them through `infisical run` without loading
`.env`, write an encrypted cold-storage archive outside the project, and only
then delete the local `.env`.

The tool is a single, dependency-free Python package (standard library only).
It never needs to print a secret value to do its job.

```text
 .env --parse--> preflight --> Infisical write --> read-back comparison
                                                     |
                                                    v
 .env <--gated delete-- encrypted archive <-- runtime verification (infisical run)
```

## Why this exists

Removing `.env` is the easy part. Removing it **safely** means being able to
prove four things first:

1. the vault accepted every expected key,
2. the vault returns exactly those values,
3. a process launched with the vault wrapper receives them at runtime even when
   `.env`-derived variables are removed from the environment, and
4. an encrypted copy exists outside the project and can be decrypted and
   compared before anything is deleted.

This tool enforces all four as hard gates and reports exactly which stage failed
otherwise.

## Safety guarantees

- **Dry-run by default.** Only an explicit `--apply` performs writes, creates an
  archive, or deletes anything. `--dry-run` can be passed explicitly for CI.
- **Deletion is gated.** `.env` is removed only when all of the following are
  true:
  - `--apply` was explicitly requested,
  - vault import completed for every expected key,
  - a read-back of every key matched the source values,
  - runtime verification under `infisical run` passed (including optional smoke
    commands),
  - the encrypted archive was written **outside** the project tree, decrypted,
    and its checksum, manifest, key list and embedded backup all matched.
- **No silent fallbacks.** A failure in any stage stops the pipeline before
  deletion and names the stage.
- **Secret redaction everywhere.** Registered secret values and credential-shaped
  text are scrubbed from stdout, stderr, logs, JSON reports, tracebacks and error
  messages. Reports contain key **names**, counts, statuses, timings, paths and
  encrypted-archive checksums only.
- **No plaintext secret files.** The only plaintext copy written by the tool is a
  short-lived staging directory (in the system temp directory, or under the
  archive directory when temp resolves inside the project), used to build the
  tarball; it is overwritten and removed in a `finally` block. The archive itself
  is always encrypted; there is no plaintext archive mode.
- **Fail closed on ambiguity.** Duplicate keys are an error unless
  `--allow-duplicate-keys` is passed. Ambient values that could be confused with
  vault injection block verification unless `--allow-ambient-env` is passed (and
  even then they are removed from the verification environment).
- **Blank values are caught before sync.** The Infisical CLI rejects empty secret
  values and validates an entire `secrets set` batch before writing, so a single
  blank key can abort a chunk mid-run. `migrate` and `doctor` report the affected
  key names (never values) before any write. Fill or remove those keys, or pass
  `--skip-empty-values` to sync the remaining keys; the encrypted archive still
  contains the original `.env`, and `.env` is retained because the skipped keys
  are not in the vault.

## Requirements

- Python 3.10 or newer.
- The [Infisical CLI](https://infisical.com/docs/cli/overview) on `PATH`, either
  logged in (`infisical login`) or provided an `INFISICAL_TOKEN`.
- One archive encryption backend:
  - [`age`](https://github.com/FiloSottile/age) (recommended), with a recipient
    and the matching identity file, or
  - `gpg` (symmetric passphrase or public-key recipients).

No Python runtime dependencies are installed.

## Install

```console
python -m pip install .
```

or, for development:

```console
python -m pip install -e ".[dev]"
```

Both `env-to-infisical` and `python -m env_to_infisical` run the same CLI.

## Guided setup

Save the two non-secret defaults once, so later runs do not need `--archive-dir`,
`--age-identity`, or a pasted `age1...` recipient:

```console
env-to-infisical setup            # dry-run preview
env-to-infisical setup --apply    # writes the user config
```

Setup looks for an existing cold-storage base (`~/cold-storage` by default), finds
`env-backup.key` beside the user config (for example
`%APPDATA%\env-to-infisical\env-backup.key`), or generates it with
`age-keygen`. It writes only `archive_base` and `age_identity` (plus any other
already-configured non-secret keys) to the user config and never displays private
key material. The public `age1...` recipient is derived automatically from the
identity file.

## Quick start

### 1. Make the vault available

Log in once with the Infisical CLI, or export an `INFISICAL_TOKEN` in the shell
that runs the migration. The token is read from the environment and is never
passed on a command line or written to a report.

```console
infisical login
```

### 2. Prepare encrypted cold storage

Run the guided setup once (see above). It detects or generates an `age` identity
outside the project and saves the archive base. The identity must be available
because the archive is decrypted and verified before deletion; losing it means
losing the archive.

The manual equivalent remains supported:

```console
mkdir -p "$HOME/.config/env-to-infisical"
age-keygen -o "$HOME/.config/env-to-infisical/age.key"
```

When `--age-identity` is configured (by flag, environment, or user config) and no
recipient is supplied, the public `age1...` key is read from the identity file's
header (or via `age-keygen -y`). You only need `--age-recipient` to override it.

Symmetric GPG is also supported:

```console
export ENV2INFISICAL_GPG_PASSPHRASE   # set the value via your secret manager
gpg --symmetric --cipher-algo AES256 < backup.tar.gz > backup.tar.gz.gpg
```

Do not place the passphrase in shell history, a repository file, or this tool's
arguments. The tool reads it from the named environment variable or from a
private file passed with `--gpg-passphrase-file`.

### 3. Dry-run

In an interactive terminal, omit `--env-file` to pick the project folder from a
native dialog (or a numbered terminal list with `--tui-select`):

```console
env-to-infisical migrate
```

The selected folder supplies `<folder>\.env`, the project root for archive
containment, and the project-folder name used by `archive_base`. `.infisical.json`
is searched in the project directory and then upward through parent directories
(stopping at your home directory or the filesystem root), so a config written by
`infisical init` at a repository root is still found. If the project id is still
unknown, the tool asks you to choose from `infisical secrets-manager projects
get`; when that listing is unavailable it prompts for a project id or slug, so no
UUID needs copying.

The fully explicit form still works and always takes precedence:

```console
env-to-infisical migrate \
  --env-file .env \
  --project-id <infisical-project-id> \
  --environment dev \
  --secret-path / \
  --archive-dir D:\cold-storage\my-project \
  --age-recipient age1<recipient> \
  --age-identity "$HOME/.config/env-to-infisical/age.key"
```

The dry run parses the file, checks the CLI, credentials, provider scope,
encryption backend, archive location and ambient-environment conflicts, and
prints the plan. It writes nothing and deletes nothing.

### Secrets without an existing `.env`

When the selected project folder has no `.env`, an interactive session switches
to hidden secret entry instead of failing. If `<folder>\.env.example` (or
`.env.template`) exists, its key names seed the prompts, so you only type values;
press Enter to skip an optional key. You can then add extra key names until you
enter a blank name. Force this mode with `--prompt-secrets` (alias `--init`):

```console
env-to-infisical migrate --prompt-secrets
```

Values are read with `getpass.getpass`, never echoed, and kept in memory. No
plaintext `.env` is written to the project folder. After `--apply`, the secrets
go straight to Infisical, verification runs under `infisical run`, and the
encrypted cold-storage archive is written and decrypt-verified. The deletion
stage then reports `skip / deleted=False` because there was no `.env` on disk.

### 4. Apply

Re-run the same command with `--apply`:

```console
env-to-infisical migrate ... --apply
```

On success the output shows each stage, the archive path and size, and
`deletion: ok`. The local `.env` is gone.

If you want the archive and verification without deleting `.env`, add
`--keep-dotenv`.

### 5. Confirm the application starts under the vault

```console
infisical run --projectId <infisical-project-id> --env dev -- python app.py
```

## Dry-run versus apply

| Action | Dry-run (default) | `--apply` |
| --- | --- | --- |
| Parse `.env` | yes (or hidden secret entry when absent) | yes |
| Detect empty-valued keys | yes (blocks unless `--skip-empty-values`) | yes |
| Provider/encryptor/archive preflight | yes (read-only) | yes |
| `infisical --version` | yes | yes |
| `infisical secrets set` | no | yes |
| Vault read-back | no | yes |
| `infisical run` verification probe | no | yes |
| Create archive directory / archive | no | yes |
| Decrypt and verify archive | no | yes |
| Delete `.env` | no | only if every gate passes |

## CLI reference

### Default resolution

Explicit flags always win. When a flag is omitted, the tool resolves it in this
order: environment variable, optional non-secret user config file, then project
auto-detection.

- `--project-id` falls back to `ENV_TO_INFISICAL_PROJECT_ID`, then
  `INFISICAL_PROJECT_ID`, then `project_id` in the user config, then
  `workspaceId` from the nearest `.infisical.json` at or above the project root
  (and the `.env` parent), stopping at the user home directory or filesystem
  root. The resolved path is recorded in the source note. In an interactive
  terminal, an unresolved id prompts with the result of
  `infisical secrets-manager projects get`; if that listing cannot be read, the
  tool asks for a project id or slug directly.
- `--archive-dir` falls back to `ENV_TO_INFISICAL_ARCHIVE_DIR` (or
  `ENV2INFISICAL_ARCHIVE_DIR`), then `archive_dir` in the user config, then
  `ENV_TO_INFISICAL_ARCHIVE_BASE/<project-folder-name>` or
  `archive_base/<project-folder-name>` from the user config.
- `--age-recipient` falls back to `ENV_TO_INFISICAL_AGE_RECIPIENT`
  (comma- or whitespace-separated), then `age_recipient` in the user config.
  When a recipient is still absent but `--age-identity` resolved, the public
  `age1...` recipient is derived from the identity file's `# public key:` header
  (or `age-keygen -y`) instead of being pasted.
- `--age-identity` falls back to `ENV_TO_INFISICAL_AGE_IDENTITY` (or
  `ENV2INFISICAL_AGE_IDENTITY`), then `age_identity` in the user config.

The optional user config is JSON at `%APPDATA%\env-to-infisical\config.json` on
Windows or `$XDG_CONFIG_HOME/env-to-infisical/config.json` (default
`~/.config/env-to-infisical/config.json`) elsewhere. Override its location with
`ENV_TO_INFISICAL_CONFIG`. Only non-secret keys are read: `project_id`,
`archive_dir`, `archive_base`, `age_recipient`, and `age_identity`. Never put
passwords, tokens, or other secret values in this file.

### `migrate`

| Option | Purpose |
| --- | --- |
| `--env-file PATH` | `.env` to migrate (default `.env`, or interactive folder selection when omitted in a terminal). Explicit wins over selection flags. |
| `--select-folder`, `--interactive` | Open the native folder picker and resolve `<selected>\.env`. |
| `--tui-select` | Skip the desktop dialog and use the numbered terminal folder list. |
| `--project-root PATH` | Containment boundary; defaults to the env file's (or selected folder's) directory. The archive directory must resolve outside it. |
| `--provider NAME` | Vault provider (default `infisical`). |
| `--project-id ID` | Infisical project id (default `ENV_TO_INFISICAL_PROJECT_ID`, `INFISICAL_PROJECT_ID`, user config, or `.infisical.json`). |
| `--environment SLUG` | Infisical environment (default `INFISICAL_ENV` or `dev`). |
| `--secret-path PATH` | Secret folder path (default `INFISICAL_SECRET_PATH` or `/`). |
| `--infisical-binary PATH` | Override the `infisical` executable. |
| `--token-env NAME` | Environment variable holding the token (default `INFISICAL_TOKEN`). |
| `--chunk-size N` | Keys per `secrets set` call (default 20). |
| `--provider-timeout SECONDS` | Per-command timeout (default 120). |
| `--archive-dir PATH` | Encrypted cold-storage directory outside the project (default `ENV_TO_INFISICAL_ARCHIVE_DIR` or `ENV_TO_INFISICAL_ARCHIVE_BASE/<project-folder-name>`). Required for apply. |
| `--encryptor auto\|age\|gpg` | Encryption backend (default `auto`). |
| `--age-recipient KEY` | age public recipient; repeatable (default `ENV_TO_INFISICAL_AGE_RECIPIENT`, user config, or derived from the identity). |
| `--age-identity FILE` | age identity used to verify the archive (default `ENV_TO_INFISICAL_AGE_IDENTITY` or user config). |
| `--gpg-recipient ID` | GPG recipient; repeatable. Omit for symmetric mode. |
| `--gpg-passphrase-env NAME` | Environment variable holding the symmetric passphrase. |
| `--gpg-passphrase-file PATH` | Private file holding the symmetric passphrase. |
| `--verify-command CMD` | Extra smoke command run under the vault; repeatable. |
| `--verify-timeout SECONDS` | Probe/smoke timeout (default 180). |
| `--allow-ambient-env` | Allow migrated keys to already exist in the parent shell. They are still removed from the verification environment. |
| `--allow-duplicate-keys` | Keep the last value for duplicate keys instead of failing. |
| `--skip-empty-values` | Omit keys with empty values from vault sync and runtime verification instead of blocking. The archive still contains the original `.env`, and `.env` is retained. |
| `--prompt-secrets`, `--init` | Enter secrets interactively with hidden input instead of reading a `.env`. Requires that no `.env` exists in the project folder. |
| `--keep-dotenv` | Archive and verify, but skip deletion. |
| `--report PATH` | Write a JSON report (key names only). |
| `--json` | Print the report as JSON on stdout. |
| `--apply` / `--dry-run` | Mutating mode / explicit non-mutating mode. |
| `--log-level LEVEL` | `debug`, `info`, `warning`, `error`. |

Running the CLI with no subcommand is equivalent to `migrate`, so
`env-to-infisical --env-file .env ...` works.

### `doctor`

Read-only readiness check: parses the file, runs provider preflight, checks the
encryption backend, archive containment and ambient conflicts, and scans the
project for standalone private key material (age, SSH, PEM) that would be
published or archived alongside the secrets it protects. Exits `0` when
ready and `4` when any check fails. Supports the same scanning, provider and
archive options as `migrate`.

`migrate` applies the same containment rule to the age identity itself: if the
identity file resolves inside the project being migrated, preflight fails and
nothing is written.

### `providers`

Lists registered vault providers and archive encryptors.

### `setup`

Saves non-secret defaults to the user config. It is a dry-run preview unless
`--apply` is passed.

| Option | Purpose |
| --- | --- |
| `--archive-base PATH` | Cold-storage base outside projects (for example `H:\cold-storage`). |
| `--age-identity FILE` | age identity file; generated with `age-keygen` when missing. |
| `--age-keygen-binary PATH` | Override `age-keygen` (default `age-keygen`). |
| `--config PATH` | Override the user config path. |
| `--json` | Print a JSON summary (paths and public recipient only). |
| `--apply` / `--dry-run` | Write the config / explicitly preview only. |

In an interactive terminal setup prompts for a missing archive base and identity,
defaulting to `~/cold-storage` and `env-backup.key` beside the config file. On first use, `migrate` and `doctor`
also print a one-time prompt pointing at `setup --apply` when no saved defaults
exist; declining changes nothing.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success (including a completed dry-run). |
| `2` | Invalid command-line usage, or a cancelled interactive selection. |
| `3` | `.env` could not be read or parsed unambiguously. |
| `4` | Preflight failed (credentials, project, encryptor, archive location, ambient conflict, or unsupported empty values). |
| `5` | Vault import or read-back did not complete for every key. |
| `6` | Runtime verification under `infisical run` failed. |
| `7` | Archive creation or verification failed. |
| `8` | Deletion was requested but a prerequisite was not satisfied. |
| `9` | Secret material was detected at an output boundary; output was suppressed. |
| `10` | Unexpected internal error. |
| `130` | Interrupted. |

A dry-run exits `4` when preflight would block an apply, so it can be used as a
CI readiness gate. Exit codes are stable across releases.

## How runtime verification works

`infisical run` injects the project's secrets into a child process. Verification
runs a tiny standard-library probe through the provider's runtime wrapper:

1. The parent environment is copied with **every migrated key removed**.
   A value exported earlier by the shell cannot masquerade as vault injection.
2. The probe receives the expected key/value pairs through an environment
   payload, compares them inside the child, and writes **booleans only**:
   whether each key is present and whether its value matches.
3. Any migrated key already present in the parent environment is reported as an
   ambient conflict and blocks the run by default, because attribution is
   ambiguous.
4. Optional `--verify-command` smoke commands run under the same wrapper with
   the same scrubbed environment and must exit zero. Their output is redacted
   before it appears in any message.

The probe never loads `.env`, and `infisical run` does not read `.env` itself.
If verification fails, the archive is never created and `.env` is never touched.

## Archive layout

```text
<archive-dir>/
  env-backup-20261129T120000Z-1a2b3c4d.tar.gz.age          # encrypted bundle
  env-backup-20261129T120000Z-1a2b3c4d.tar.gz.age.manifest.json
  env-backup-20261129T120000Z-1a2b3c4d.tar.gz.age.report.json
```

Inside the encrypted `tar.gz`:

- `env.backup` — the original `.env` bytes,
- `manifest.json` — format marker, timestamps, tool version, source basename,
  key count, sorted key names, and the SHA-256 of the backup.

The plaintext sidecar contains only the archive name, its SHA-256, size, key
count, timestamp and format version. The report contains key names, counts,
statuses, paths and the encrypted archive checksum.

Before deletion the tool decrypts the archive to its staging area, compares the
decrypted tarball checksum, opens it, checks the member list, re-hashes
`env.backup`, and compares the manifest's key list and checksum. Any mismatch
aborts the run.

### Recovery

```console
age --decrypt --identity "$HOME/.config/env-to-infisical/age.key" \
  env-backup-<timestamp>-<id>.tar.gz.age \
  | tar -xO env.backup > .env
chmod 600 .env
```

For symmetric GPG, use `gpg --decrypt` with the same passphrase source. Treat
the recovered file as secret: do not commit it, and remove it again once the
vault is reachable.

## What is never emitted

- Secret values, in any format, including encoded variants.
- Vault tokens or passphrases.
- age private key material; only a public `age1...` recipient may be shown.
- Command lines containing values (planned steps list key names and say
  `values redacted`).
- `.env` line contents in parse errors (line numbers and key names only).
- Plaintext archive members in logs or reports.

A final guard re-scans every report before printing or writing it and refuses to
emit anything that still contains a registered secret.

## Security notes and limitations

- The Infisical CLI accepts secret values only as positional arguments, so
  `infisical secrets set` exposes values in the local process list while it runs.
  Run the tool on a trusted host and prefer short-lived tokens. The token itself
  is always supplied through the environment, never argv.
- Archive verification requires the decryption key. For `age` this means
  `--age-identity`; for symmetric GPG it means the passphrase source. This is
  deliberate: an archive that cannot be read back cannot authorise deletion.
- `--allow-ambient-env` only silences the attribution warning. Ambient values are
  still removed from the verification environment, so injection must still work.
- `.env` parsing does not expand `$VARIABLES`. Expansion would silently read
  values from the process environment and make the migration ambiguous.
- The Infisical CLI does not accept empty secret values. `migrate` and `doctor`
  detect them up front; use `--skip-empty-values` to omit them, or fill/remove
  the keys. Skipping retains `.env` because those keys are not in the vault.
- Multiline values are supported only inside single or double quotes.
- Only the specified `.env` file is migrated. Run the tool separately for
  `.env.local`, `.env.production`, etc.
- Deleting `.env` is an unlink, not a forensic wipe. Filesystem journals, backups
  and SSD wear-levelling may retain old blocks; the encrypted archive is the
  recovery path. Group/other-readable `.env` files produce a warning so you can
  `chmod 600` before migrating.
- Temporary staging is overwritten and removed on a best-effort basis. The
  operating system may still retain data; full-disk encryption is recommended.
- On Windows, environment variable names are case-insensitive; conflict checks
  normalise case accordingly. File permission hardening is best effort.

## Extending without refactoring the core

### Additional vault providers

Implement `env_to_infisical.vault_provider.VaultProvider`:

```python
class MyVault(VaultProvider):
    name = "my-vault"

    def preflight(self): ...
    def plan_import(self, keys): ...
    def import_secrets(self, secrets, *, dry_run): ...
    def readback(self, secrets): ...
    def runtime_argv(self, argv): ...
```

Register it at import time:

```python
from env_to_infisical.vault_provider import register_provider
register_provider("my-vault", lambda settings, runner, redactor: MyVault(settings, runner))
```

Or ship it as a separate distribution and advertise the
`env_to_infisical.vault_providers` entry-point group:

```toml
[project.entry-points."env_to_infisical.vault_providers"]
my-vault = "my_package.provider:factory"
```

Plugin discovery failures are reported as warnings and never break the core.

### Additional archive backends

Subclass `env_to_infisical.encryption.Encryptor` (`preflight`, `encrypt`,
`decrypt`, `extension`) and select it in `create_encryptor`. The archiver only
depends on the interface, so an HSM, KMS or object-lock backend can be added
without changing the deletion gate.

### Hosts and tests

`env_to_infisical.cli.run(argv, deps=...)` accepts a `Dependencies` object with
injectable command runner, provider factory, encryptor factory, clock and output
streams. The test suite uses this seam to exercise the full pipeline without a
live vault.

## Development

```console
python -m pytest
```

The suite covers:

- `.env` parsing (quoting, multiline values, comments, BOM/CRLF, duplicates,
  invalid keys, empty-value detection, value-free error messages),
- redaction (exact values, encoded variants, credential patterns, logger and
  report boundaries),
- provider write chunking, read-back comparison, empty-value rejection and
  redacted failures,
- verifier success/failure, environment scrubbing and ambient conflicts,
- archive encryption, decrypt verification, cleanup and containment,
- the deletion gate (every prerequisite and the change-after-archive guard),
- end-to-end dry-run versus apply, and verification/sync/archive failures that
  must leave `.env` untouched.

No test fixture contains a real credential.

## Ownership

This is an original implementation that vendors no third-party code and has no
runtime dependencies. Licensing of the repository is left to its owner so the
same core can be distributed as open source or as part of a commercial offering.
