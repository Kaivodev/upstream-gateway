# Released package replay corpus

Every host commit must load every archived package and reproduce its release report byte for byte. A host change that alters any report cannot be released. Coverage starts at v0.2.0. The v0.1.0 components lack the `client-ip` and `device` fields of `create-payment-input` that the host has required since v0.2.0.

The corpus is append only. Keep every released package, fixture and report forever. When the same package appears in another release, the importer may add that origin to its record. The package bytes and original evidence are immutable.

## Contents

- `blobs/<sha256>` holds the exact canonical manifest, component, original fixture files and canonical replay report. Identical bytes share a blob.
- `packages/<package_sha256>.json` records the plugin code and version, source commit, sorted release origins, file references and evidence hashes. The filename hashes the concatenated manifest and component bytes. Fixture paths are relative to the packaged directory. Each record is canonical JSON on one line without a trailing newline.
- `corpus.lock` lists the SHA-256 of each record and its relative path, sorted by package filename. Review this diff on every import. Deleting a record, removing an origin or replacing previously released evidence violates the append-only rule.

## Rebuild and add a release

On the release and approval host (`x86_64-unknown-linux-gnu`), use the pinned tools and have the locked Cargo dependencies available locally. Run the following from the repository root, setting the ref to a local release tag or full commit. The output directory must be new or empty.

```sh
set -e
ref=v0.9.0
out=$(mktemp -d)
python3 scripts/corpus.py rebuild --ref "$ref" --out "$out"
for package in "$out"/*/; do
    package=${package%/}
    python3 scripts/corpus.py add --package "$package" \
        --report "$package.report.json" --origin "$ref"
done
make corpus
```

The rebuild uses a temporary detached worktree, a private Cargo target directory and that commit's own `pluginctl` for build, package and replay. It checks that the release worktree is clean and removes it. The report stored here comes from that release binary. The current host uses the recorded report as its expected output.

The build host contributes to the source closure and can change the component bytes. Outputs made with `--allow-other-host` are for local experiments only and must never be added to the release corpus. To exercise the checks on local samples, set `KAIVO_CORPUS_DIR` to a temporary directory before running `add` and `make corpus`. Relative paths resolve from the repository root. Without that override both use this directory. An empty corpus fails verification.
