# DeltaMerge

DeltaMerge is an encrypted incremental backup tool for directories. It stores the oldest snapshot as separate compressed files. Later snapshots store Zstandard patches against the preceding versions of changed files and group those patches into one repository object per snapshot.

When a snapshot expires, DeltaMerge merges its changes into the next snapshot. When the oldest one expires, it promotes the next snapshot to the full base and reuses the unchanged file objects.

## Quick start

DeltaMerge runs on Linux with Python 3.11 or newer and `libzstd`. Install from a checkout with `pipx install .` or into a virtual environment with `pip install .`.

```sh
dmb init -r ./repository
dmb backup -r ./repository ./documents
dmb snapshots -r ./repository
dmb restore -r ./repository latest --target ./restored-documents
dmb check -r ./repository
```

`deltamerge` and `dmb` are the same command. Set `DELTAMERGE_REPOSITORY` to omit `-r`. For unattended runs, supply `--password-file` or `DELTAMERGE_PASSWORD_FILE`.

## Retention

Use `hold` to protect a restore point. `forget --keep-last 7` keeps the seven newest points and any older held points. Run `prune` to reclaim unreferenced objects, or use `forget --prune` to do both together.

```sh
dmb hold -r ./repository SNAPSHOT_ID
dmb forget -r ./repository --keep-last 7 --dry-run
dmb forget -r ./repository --keep-last 7 --prune
```

The repository publishes a new index after writing and syncing its objects. An interrupted write can leave unreferenced objects for `prune`. `check` reconstructs each selected snapshot and verifies file contents against its stored hashes.

## Current scope

This version uses local POSIX filesystems for repositories, with one chain per named backup set. It preserves regular files, directories, symlink targets, permission bits, and modification times. A restore targets a new or empty directory. Backups normally reuse file results when their source metadata matches. Pass `--read-all` to read every file. For a consistent view of a live application, back up a filesystem snapshot or a saved export.

Keep the repository password separately from the repository. Copying an idle repository and retaining its password is sufficient to open it on another Linux machine.
