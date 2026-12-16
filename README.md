<h1 align="center">
  <img src="crates/tamesu_server/assets/tamesu-stacked.svg" width="220" alt="Tamesu">
</h1>

The name Tamesu comes from the Japanese verb 試す (_tamesu_), which means "to try."

Tamesu gives a local HTTP service a public URL with a relay server & CLI. Each developer runs the CLI next to the service they want to share and OpenID Connect (OIDC) controls who can create tunnels and sign in to the dashboard.

## Installation

Install the CLI on the computer that runs your local service. If you use an existing relay, you do not need to install the server.

### With Nix

Enable `nix-command` and `flakes`. If you want to use Cachix, configure it before you install Tamesu.

<details>
<summary>Optional: Use the Cachix binary cache</summary>

Nix can download the CLI and server from Cachix instead of compiling them locally. If you trust the Tamesu cache, add these lines to `~/.config/nix/nix.conf`:

```ini
extra-substituters = https://tamesu.cachix.org
extra-trusted-public-keys = tamesu.cachix.org-1:4IOfeuqbrbZWW5ZS1BpgVAMI8+sB2CjhlBCpQ4/xlLQ=
```

On a multi-user installation, ask the administrator to add these settings to the system Nix configuration and restart the Nix daemon. Nix builds any missing packages locally.

</details>

Install the CLI:

```sh
nix profile install github:George-Miao/tamesu#tamesu
```

To host the relay without Docker, install the server on the relay host:

```sh
nix profile install github:George-Miao/tamesu#tamesu_server
```

### Without Nix

Install [Rust and Cargo](https://rustup.rs/). The TLS library also needs a C compiler and build tools. On Debian or Ubuntu, run:

```sh
sudo apt-get install build-essential cmake pkg-config
```

Then install the CLI:

```sh
cargo install --locked --git https://github.com/George-Miao/tamesu tamesu
```

## Set up the relay

Install Docker on a Linux host. Replace `relay.example.com` with your hostname in all steps.

### 1. Set up OIDC

1. In your identity provider, create a **confidential web application**. Use the authorization code flow with PKCE (S256) and the `openid` scope.
2. Register `https://relay.example.com/auth/callback` as the redirect URI.
3. Copy the issuer URL, client ID and client secret.
4. (Optional) If you want to limit who can create a channel, find the subject ID (`sub`) for each user.

### 2. Start the server with Docker

On the server, create a private directory outside the repository. Save the following settings in a file named `relay.env` in that directory. Replace the example values with yours.

```dotenv
TAMESU_RELAY=https://relay.example.com
OIDC_ISSUER=https://login.example.com/realms/team
OIDC_CLIENT_ID=tamesu
OIDC_CLIENT_SECRET=replace-with-your-client-secret
OIDC_SUBJECTS=alice-id,bob-id #Optional
```

Use commas between subject IDs. If you remove `OIDC_SUBJECTS`, any user who can sign in to this OIDC application can publish a tunnel.

Run these commands from the directory that contains `relay.env`:

```sh
chmod 600 relay.env
docker run -d --name tamesu --restart unless-stopped \
  --env-file relay.env \
  -p 127.0.0.1:8080:8080 \
  ghcr.io/george-miao/tamesu:latest
docker logs tamesu
```

To use a specific release, replace `latest` with the Git tag, for example `v0.2.0`. The `latest` tag points to the highest stable version.

When you push a tag in the form `vX.Y.Z`, GitHub Actions publishes the image with that tag and creates a GitHub release. Pushes to `main` update `latest-unstable` and `main-<short commit ID>` only.

### 3. Set up a reverse proxy (optional)

You can expose the relay port directly through your own TLS listener and skip to step 4. For example, use `stunnel` on the Docker host to accept TLS on port 443 with your certificate and forward traffic to `127.0.0.1:8080`. Here're three possible setups:

<details>
<summary>Cloudflare Tunnel</summary>

1. In the [Cloudflare dashboard](https://dash.cloudflare.com/?to=/:account/tunnels), open **Networking > Tunnels** and select **Create a tunnel**.
2. Name the tunnel `tamesu`. Select the server's operating system. Run the installation command on the Docker host, not in the relay container. Keep the tunnel token private.
3. When `cloudflared` connects, select **Routes > Add route > Published application**.
4. Set the hostname to `relay.example.com`. Leave the path empty. Set the service URL to `http://127.0.0.1:8080` and save the route.

Use one route for the whole hostname. Do not put a Cloudflare Access sign-in page in front of it. The CLI needs a WebSocket connection at `/connect`, and visitors need direct access to the public URLs. Set a Cloudflare cache rule to bypass the cache for this hostname so old responses do not remain available after a tunnel closes.

</details>

<details>
<summary>Caddy</summary>

Point the DNS record for `relay.example.com` at the server. Allow inbound TCP traffic on ports 80 and 443. Keep port 8080 private.

Use this `/etc/caddy/Caddyfile`. If you already have a global options block, put `servers` in that block. Caddy gets a TLS certificate automatically and supports WebSocket connections by default.

```caddyfile
{
    servers {
        timeouts {
            read_header 10s
        }
    }
}
relay.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

Validate the file and reload Caddy:

```sh
sudo caddy validate --config /etc/caddy/Caddyfile
sudo systemctl reload caddy
```

</details>

<details>
<summary>NGINX</summary>

Point the DNS record for `relay.example.com` at the server. Allow inbound TCP traffic on ports 80 and 443. Keep port 8080 private.

Get a TLS certificate for your hostname first. Add these blocks inside the `http` section of your NGINX configuration. Change the certificate paths if necessary.

```nginx
map $http_upgrade $tamesu_connection {
    default upgrade;
    ''      close;
}
server {
    listen 80;
    server_name relay.example.com;
    return 308 https://relay.example.com$request_uri;
}
server {
    listen 443 ssl;
    server_name relay.example.com;
    ssl_certificate /etc/letsencrypt/live/relay.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/relay.example.com/privkey.pem;
    client_header_timeout 10s;
    client_max_body_size 8m;
    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $tamesu_connection;
        proxy_read_timeout 5m;
    }
}
```

Check the configuration and reload NGINX:

```sh
sudo nginx -t
sudo systemctl reload nginx
```

</details>

### 4. Check the relay

Open `https://relay.example.com/` and sign in, then use the CLI to share a service. If the dashboard works but the CLI cannot connect, check that the proxy allows WebSocket upgrades at `/connect`. Do not remove the tunnel ID from the path. The relay does that.

## Local development

Choose one setup. Run the commands from the repository root. You do not need Docker or Cloudflare to run Tamesu locally.

### Option 1: With Nix

Install Nix and enable `nix-command` and `flakes`. Enter the development shell:

```sh
nix develop
```

The shell includes Rust nightly, Cargo, rustfmt, Clippy, rust-analyzer and the native build tools. If you use direnv, run `direnv allow` once instead. It loads the same shell when you enter the directory.

### Option 2: Without Nix

Install rustup and the [native build tools](#without-nix), then select Rust nightly. The project uses nightly settings for rustfmt.

```sh
rustup toolchain install nightly --profile minimal --component rustfmt,clippy
export RUSTUP_TOOLCHAIN=nightly
```

### Build and test

These commands work with either setup:

```sh
cargo build --locked --workspace
cargo test --locked --workspace
```

### Run a local relay

If you already have a relay, skip to [Share a local service](#share-a-local-service).

Create a separate development application as described in [Set up OIDC](#1-set-up-oidc). Use `http://127.0.0.1:8080/auth/callback` as its redirect URI. Save these settings in a private file at `$HOME/tamesu-dev.toml`. Replace the example values with your own.

```toml
[oidc]
issuer = "https://login.example.com/realms/team"
client_id = "tamesu-dev"
client_secret = "replace-with-your-client-secret"
subjects = ["your-subject-id"]
```

```sh
chmod 600 "$HOME/tamesu-dev.toml"
cargo run --locked -p tamesu_server -- --config "$HOME/tamesu-dev.toml"
```

Open `http://127.0.0.1:8080/` to sign in to the dashboard. Leave the relay running. Open a second terminal in the repository and enter the same development shell or set `RUSTUP_TOOLCHAIN=nightly` again.

## Share a local service

Sign in with `tamesu login <URL>`. For a local relay, run:

```sh
tamesu login http://127.0.0.1:8080
```

For a public relay, use `https://relay.example.com` instead. The CLI remembers the last successful login. To share through another saved relay, use `tamesu share --relay <URL>`, `TAMESU_RELAY` or the `relay` configuration field.

Open the link from the CLI in a browser on the same computer and sign in. The browser sends a one-time code to a temporary port on `127.0.0.1`. The CLI closes the port and exchanges the code for a credential. You do not need to register another redirect URI.

If the CLI runs on a different computer, such as over SSH, use `tamesu login <URL> --manual` and paste the code into the terminal.

### Share an HTTP service

Start your service, then run:

```sh
tamesu share :3000
```

`:3000` is short for `http://localhost:3000`. You can also use a full URL such as `http://127.0.0.1:3000`.

To run the CLI from a checkout without installing it, replace `tamesu` with `cargo run --locked -p tamesu --`.

Keep the command running. It prints a URL such as `https://relay.example.com/Ab3dEf12/`. A `POST` to `https://relay.example.com/Ab3dEf12/hooks/build?run=42` reaches `http://127.0.0.1:3000/hooks/build?run=42`. The visitor cannot change the target host or port. Press Ctrl+C to close the tunnel.

### Serve a file or directory

Use `serve` when you do not have a local HTTP server. Choose a file or directory that is safe to make public.

```sh
tamesu serve ./report.pdf
tamesu serve ./public
```

A file is available at the tunnel URL. For a directory, Tamesu serves `index.html` if present. Otherwise, it lists the files and subdirectories. It skips names that start with a dot and does not follow symbolic links inside the directory.

Clients can request a single byte range of a file, for example `Range: bytes=0-1023` for the first KiB. Files and generated directory listings must still fit within 8 MiB, even when requesting a smaller range.

A full download includes a content-based `ETag`. Send it in `If-None-Match` to get `304 Not Modified` without downloading unchanged content again. To resume a download, send that same tag in `If-Range` with your `Range` header. If the file changed, Tamesu sends the new file in full.

### Choose a tunnel name

```sh
tamesu share :3000 --name demo
tamesu serve ./public --name docs
```

These commands give you `https://relay.example.com/demo/` and `https://relay.example.com/docs/`. Without a name, the relay assigns a random ID.

Names are case-sensitive. Use 1 to 64 ASCII letters, digits, hyphens or underscores. The relay reserves `auth`, `connect`, `stats` and `signed-out`. If a name is in use, choose another. **Anyone who can publish a tunnel can reuse the name after you disconnect.**

## Build the image locally

On Linux, run these commands from the repository:

```sh
nix build .#docker
docker load -i result
```

Use the image name and tag that Docker prints in place of the GHCR image in step 2.
