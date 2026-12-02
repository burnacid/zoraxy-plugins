# mtlsgw: mTLS gateway plugin for Zoraxy

This plugin protects Zoraxy proxy rules with **client certificates (mutual TLS)**. It does not modify Zoraxy.

Zoraxy's own TLS listener never asks the browser for a client certificate, and plugins only see HTTP requests. So the plugin does two jobs from one binary:

```
client ──TLS + client cert──► mtlsgw gateway :8443 ──https (loopback)──► Zoraxy :443 ──► upstream
                               • verifies cert + host policy             • access rules, auth (ZorxAuth…)
                               • adds HMAC-signed X-Mtls-* headers       • mtlsgw sniff on tagged hosts:
                                                                           valid signature → continue
client ────────────────────────direct───────────────────────────────────► no/invalid signature → 403
```

1. **Gateway.** A TLS listener (default `:8443`) asks for a client certificate and checks it against the CA and allow-lists configured for the requested host. Allowed requests are forwarded to Zoraxy with `X-Mtls-*` headers. These are signed with an HMAC key that exists only in the plugin's memory.
2. **Router plugin.** On every proxy rule tagged with the plugin, Zoraxy asks the plugin about each request. Requests without a valid, fresh (30 s) signature for that host and certificate get a 403 page that links to the gateway. Forged headers and direct hits on `:443` are rejected the same way.

Upstream applications receive `X-Mtls-Subject`, `X-Mtls-Email` and `X-Mtls-Fp` (SHA-256 of the certificate). They can use these to identify the user. Any `X-Mtls-*` header sent by a client is stripped.

## Build from source

Releases with ready-made binaries are on the [releases page](https://github.com/burnacid/zoraxy-plugins/releases).

```sh
./build.sh                  # linux/amd64 → dist/mtlsgw/{mtlsgw,icon.png}
GOARCH=arm64 ./build.sh     # Raspberry Pi etc.
GOOS=windows ./build.sh     # mtlsgw.exe
```

Requires Go ≥ 1.26. The Zoraxy plugin SDK is vendored in `mod/zoraxy_plugin`, copied from `zoraxy/src/mod/plugins/zoraxy_plugin`. When you update it, copy it again from the same Zoraxy version you run.

## Install

**From the Zoraxy App Store (recommended).** Add this repo's store source (see the [repo README](../README.md#install-from-the-zoraxy-app-store)) and install *mTLS Gateway*. Zoraxy puts it in `<plugin folder>/mTLS Gateway/`, and later updates arrive through the store.

**Manually.** Copy `dist/mtlsgw/` into Zoraxy's plugin folder, so you have `/opt/zoraxy/plugin/mtlsgw/mtlsgw`. The binary name must match the folder name. A manual copy and a store install of the same plugin ID cannot be loaded at the same time. To switch to the store, stop the plugin, move its `data/` folder to the new location, and remove the old folder.

In both cases the plugin keeps its state (CAs, policies, revocations) in `data/` inside its folder. **Uninstalling from the store deletes that folder.**

### Docker

1. Mount the plugin folder as a volume so `data/` survives container updates.
2. Publish the gateway port as well, for example:
   ```yaml
   services:
     zoraxy:
       image: zoraxydocker/zoraxy:v3.3.5
       ports: ["80:80", "443:443", "8000:8000", "8443:8443"]
       volumes:
         - ./config:/opt/zoraxy/config
         - ./plugin:/opt/zoraxy/plugin
   ```

## Setup

1. Under **Plugins**, enable *mTLS Gateway*. After a manual install, restart Zoraxy first so it finds the plugin.
2. Still under **Plugins**, add the plugin to a tag, for example `mtls`. Add that tag to each HTTP proxy rule you want to protect.
3. Open the plugin's page in Zoraxy:
   - **Certificate authorities**: generate an internal CA, or import the CA certificate of your existing PKI.
   - **Host policies**: add one policy per protected host (`app.example.com` or `*.example.com`). Pick the trusted CAs and, optionally, allowed CN, e-mail or OU patterns (`*` globs).
   - **Client certificates**: issue a certificate and download the `.p12`. Import it into the browser or OS. Then browse to `https://app.example.com:8443/`.

The gateway serves the same server certificates as Zoraxy. It reads `/opt/zoraxy/config/conf/certs` and reloads it, so ACME renewals are picked up automatically.

### Hardening (recommended)

If the plugin process stops, Zoraxy treats it as "not interested" and lets requests through. **Zoraxy fails open.** The e2e test (`8c`) confirms this. To close that gap for hosts that should *only* be reachable with a certificate:

- Create an access rule, for example *gateway-only*. Turn on its whitelist and add `127.0.0.1` only. Assign the rule to those hosts. Direct traffic is then blocked by Zoraxy's core, even when the plugin is down (test `8b`).
- Leave the whitelist option *Allow local and loopback* **off**. It also allows all private IP ranges.
- Do not add `127.0.0.1` as a trusted proxy. Zoraxy must see the gateway's loopback address.

The catch: with this rule, Zoraxy's other IP-based rules (blacklist, geo) see `127.0.0.1` for gateway traffic. The gateway logs the real client IP, and the upstream receives it in `X-Forwarded-For`.

### Gateway on port 443

Run the gateway as the only public entry point: set *Gateway listen address* to `:443`, move Zoraxy's inbound port to something internal (for example `9443`), and set *Upstream* to `https://127.0.0.1:9443`. Keep in mind that hosts without a policy are then refused by the gateway.

## 2FA

Use Zoraxy's built-in **Zoraxy Auth (ZorxAuth)** SSO. It supports TOTP and passkeys. Each user turns on 2FA themselves in a self-service portal; the admin panel can only *disable* it for a user, for recovery. Zoraxy 3.3.5 has no option to make 2FA mandatory.

1. In the Zoraxy admin panel, open the SSO page and enable the **Zoraxy Auth Gateway** (default port `5489`).
2. Add an HTTP proxy rule `auth.example.com` → `127.0.0.1:5489`.
3. Set the SSO redirect URL to `https://auth.example.com`.
4. Create the users in the Zoraxy Auth user list. If you fill in **Allowed Hosts** for a user, or for their group policy, include the SSO domain itself (`auth.example.com`) as well as the protected hosts. Otherwise signing in directly on the portal fails with *"Access to the requested host is not allowed for this user"*, because Zoraxy 3.3.5 checks the portal's own host too. A blank list allows all hosts.
5. On each proxy rule to protect, set the authentication method to Zoraxy Auth.
6. Each user opens **`https://auth.example.com/user`**, signs in, and under **Two-Factor Authentication (2FA)** clicks **Enable 2FA**. They scan the QR code with an authenticator app and confirm with a 6-digit code. Passkeys are added on the same page.

It can be combined with this plugin: the gateway forwards the request, Zoraxy runs Zoraxy Auth, and the plugin's sniff runs after it.

## Security notes

- **Plugin state.** `data/config.json` (mode 0600) contains the **private keys of internal CAs**. Back it up and protect it like any CA key.
- **Client private keys.** Issued client keys exist only in the downloaded `.p12`. They are not stored.
- **Revocation.** Revocation goes by certificate fingerprint and takes effect immediately, in both the gateway and the sniff. CRL and OCSP for external CAs are not consulted.
- **Plugin admin API.** It listens on `127.0.0.1:<random port>` and relies on Zoraxy's admin login and CSRF token (`/plugin.ui/…`). Any process on the same host or container can reach it.
- **Multiple instances.** Zoraxy can start a second instance without stopping the first, for example when *enable* is pressed on a running plugin. The newest instance takes over (`data/instance.id`). The older one releases the port and exits with status 0, so Zoraxy does not disable the plugin.
- **HTTP/3 and HTTP/2.** The gateway speaks HTTP/1.1 and HTTP/2 to clients (no HTTP/3), and HTTP/1.1 to Zoraxy. WebSockets work.

## Tests

- Unit tests: `go test ./internal/...`. They include a full loop: client → gateway → fake Zoraxy running the sniff decision.
- End-to-end against the real `zoraxydocker/zoraxy` image: `../test/run.sh`. It configures Zoraxy and the plugin through their APIs and runs 21 checks: certificate checks, the direct-access block, forged headers, external CA import with OU policy, WebSocket, revocation, fail-open hardening, and plugin restart.
