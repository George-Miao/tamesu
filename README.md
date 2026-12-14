# Tamesu

Tamesu gives a local HTTP service a public URL. Run one relay on a server. Each developer runs the CLI next to the service they want to share. The CLI connects to the relay, so developers do not need to open a port or change DNS.

**Anyone with the URL can visit the service.** OpenID Connect (OIDC) controls who can create tunnels and sign in to the dashboard. It does not protect the shared service. Add authentication to the service if it needs access control.

## Set up the relay

This example uses Docker and Cloudflare Tunnel on the same Linux host. Install Docker and add your domain to Cloudflare first. Replace `relay.example.com` with your hostname in all steps.

### 1. Set up OIDC

1. In your identity provider, create a **confidential web application**. Use the authorization code flow with PKCE (S256) and the `openid` scope.
2. Register `https://relay.example.com/auth/callback` as the redirect URI. The CLI and dashboard use the same URI.
3. Copy the issuer URL, client ID and client secret. Use the exact issuer URL, not the discovery document URL.
4. Find the subject ID (`sub`) for each user who can publish a tunnel. This value can differ from the user's name or email address.

### 2. Start the server with Docker

On the server, create a private directory outside the repository. Save the following settings in a file named `relay.env` in that directory. Replace the example values with yours.

```dotenv
TAMESU_RELAY=https://try.miao.dev
OIDC_ISSUER=https://login.example.com/realms/team
OIDC_CLIENT_ID=tamesu
OIDC_CLIENT_SECRET=replace-with-your-client-secret
OIDC_SUBJECTS=alice-id,bob-id
```

Use commas between subject IDs. If you remove `OIDC_SUBJECTS`, **any user who can sign in to this OIDC application can publish a tunnel**.

Run these commands from the directory that contains `relay.env`:

```sh
chmod 600 relay.env
docker run -d --name tamesu --restart unless-stopped \
  --env-file relay.env \
  -p 127.0.0.1:8080:8080 \
  ghcr.io/george-miao/tamesu:latest-unstable
docker logs tamesu
```

Look for `Listening on` in the logs. Docker only exposes port 8080 to the host. Keep one relay instance running. It stores active tunnels, sign-ins and history in memory. After a restart, sign in again and start new tunnels.

### 3. Connect Cloudflare Tunnel

1. In the [Cloudflare dashboard](https://dash.cloudflare.com/?to=/:account/tunnels), open **Networking > Tunnels** and select **Create a tunnel**.
2. Name the tunnel `tamesu`. Select the server's operating system. Run the installation command on the Docker host, not in the relay container. Keep the tunnel token private.
3. When `cloudflared` connects, select **Routes > Add route > Published application**.
4. Set the hostname to `relay.example.com`. Leave the path empty. Set the service URL to `http://127.0.0.1:8080` and save the route.
5. Open `https://relay.example.com/` and sign in. The dashboard shows only your tunnels, history and views.

Use one route for the whole hostname. Do not put a Cloudflare Access sign-in page in front of it. The CLI needs a WebSocket connection at `/connect`, and visitors need direct access to the public URLs. Set a Cloudflare cache rule to bypass the cache for this hostname so old responses do not remain available after a tunnel closes.

You can use another reverse proxy instead of Cloudflare Tunnel. Serve HTTPS, forward all paths without changes, allow WebSocket upgrades at `/connect` and set a request header timeout.

## Share a local service

On the developer's computer, install Nix with flakes enabled. From a checkout of this repository, run:

```sh
nix build .#tamesu
export TAMESU_RELAY=https://relay.example.com
./result/bin/tamesu login
```

Open the link from the CLI, sign in and paste the one-time code into the terminal. Start your service, then run:

```sh
./result/bin/tamesu share http://127.0.0.1:3000
```

Keep the command running. It prints a URL such as `https://relay.example.com/Ab3dEf12/`. A `POST` to `https://relay.example.com/Ab3dEf12/hooks/build?run=42` reaches `http://127.0.0.1:3000/hooks/build?run=42`. The visitor cannot change the target host or port. Press Ctrl+C to close the tunnel.

## Build the image locally

On Linux, run these commands from the repository:

```sh
nix build .#docker
docker load -i result
```

Use the image name and tag that Docker prints in place of the GHCR image in step 2.

On each push to `main`, GitHub Actions builds the Linux AMD64 image with Nix. It publishes two tags to GitHub Container Registry: `main-` followed by the first seven characters of the commit ID, and `latest-unstable`. Use the commit tag to keep a specific build. For a fork, use `ghcr.io/owner/repository` in lowercase. If the package is private, sign in with `docker login ghcr.io` before you pull it.
