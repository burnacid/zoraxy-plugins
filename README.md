# Zoraxy plugins

These are plugins for the [Zoraxy](https://github.com/tobychui/zoraxy) reverse proxy. Zoraxy itself is not modified. Each plugin can be installed from Zoraxy's **App Store** through this repo's plugin store index.

| Plugin | What it does |
|---|---|
| [mTLS Gateway](mtlsgw/) | Protects proxy rules with client certificates (mutual TLS). It includes a built-in CA, issues `.p12` files, and supports per-host policies and revocation. |

## Install from the Zoraxy App Store

1. In Zoraxy, open **App Store** → **Settings** → *Plugin Store Sources*.
2. Add this source URL:
   ```
   https://raw.githubusercontent.com/burnacid/zoraxy-plugins/main/store/index.json
   ```
3. Close the dialog and resync the store. The plugins from this repo now appear in the list.
4. Install the plugin, then enable it under **Plugins**. Follow the plugin's README for setup ([mTLS Gateway](mtlsgw/README.md)).

When a new version is released, Zoraxy offers it as an update. An update only replaces the binary; the plugin's configuration in its `data/` folder is kept.

> **Uninstalling deletes the plugin folder, including `data/`.** For the mTLS Gateway, that folder holds your CA private keys. Back up `data/config.json` first.

Binaries are published for `linux_amd64`, `linux_arm64`, `linux_arm` (ARMv6+), `windows_amd64`, `darwin_amd64` and `darwin_arm64`. Each release also lists SHA-256 checksums.

## Development

Each plugin is its own Go module in its own folder. The Zoraxy plugin SDK is vendored in `<plugin>/mod/zoraxy_plugin`.

```sh
cd mtlsgw && ./build.sh     # unit tests + linux/amd64 build into dist/
bash test/run.sh            # end-to-end tests against zoraxydocker/zoraxy (Docker)
```

### Releasing

1. Bump `VersionMajor/Minor/Patch` in `<plugin>/main.go` and commit.
2. Push a tag named `<plugin>-v<version>`:
   ```sh
   git tag mtlsgw-v1.0.1 && git push origin mtlsgw-v1.0.1
   ```
3. The [release workflow](.github/workflows/release.yml) then does the rest:
   - runs the tests and checks that the tag matches the version the binary reports;
   - builds every platform and creates the GitHub release;
   - updates `store/index.json` on `main`.

   GitHub's raw-file CDN caches the index for up to 5 minutes, so Zoraxy may only see a new version a few minutes after the release finishes. "Resync" in the App Store picks it up after that.

## License

[AGPL-3.0](LICENSE), the same license as Zoraxy, which the vendored plugin SDK comes from.
