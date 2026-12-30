# AuthThingie 2

AuthThingie2 (names are still hard) is a simple web server to be used with Traefik (and probably others) [Forward Authentication](https://doc.traefik.io/traefik/middlewares/http/forwardauth/). I originally wrote AuthThingie because I have a home server running a variety of services and I wanted one consistent authentication system (and Basic Auth is pretty cumbersome). 

Other applications such as [Keycloak](https://www.keycloak.org/) or [Authelia](https://www.authelia.com/) are good, but they are pretty heavy for just myself and a few friends. 

## What's New
AuthThingie2 improves on the original in a bunch of ways

1. **Passkey support**! AuthThingie supports passkeys for authenticating via biometrics on your mobile device without even having to type your username.
2. **User management via UI**! Users can be managed via webui instead of a configuration file and restarting the service.
3. **Rule hot-reloading**! Rules are still done via config file, but the configuration is hot-reloaded so when you change the rules, the config is instantly applied without restarting.
4. **A new First Time User Experience**! Instead of having to write your config file from the ground up the first time out, you can set everything up via web ui. You can also **import your AuthThingie 1 config file** so you can easily migrate.
5. **Smaller and faster**. AuthThingie2 was rewritten from the ground up.

## Setup and Installation

### Docker Setup
AuthThingie 2 is distributed as a Docker image. All you need to do is add a block to your `docker-compose.yaml` file and set up Forward Auth in Traefik.

An example Docker Compose block would look something like:

```yaml
  auth2:
    container_name: auth
    image: lthummus/auththingie2
    restart: unless-stopped
    volumes:
       - /path/to/your/config/auththingie2:/config
    environment:
      - PUID=${PUID}
      - PGID=${PGID}
      - TZ=${TIMEZONE}
    labels:
      - traefik.enable=true
      - traefik.http.services.auth.loadbalancer.server.port=9000
      - traefik.http.routers.auth.rule=Host(`auth.example.com`)
      - traefik.http.routers.auth.entrypoints=websecure
```

### Initial Configuration
By default, AuthThingie listens on port `9000`. Once you have this up and running, go to the site you've set up and you should be automatically forwarded to the setup flow. There, you'll be able to import your AuthThingie 1 file or start from scratch. To secure the setup flow, you will need to enter a setup code to begin configuration. The setup code is randomly generated on each startup and you can find it in the application logs.

AuthThingie 2 will expect its configuration to be mounted at `/config` in the container, so make sure that is a mounted volume.

Ideally, you do not have AuthThingie2 configured behind itself during first time setup. If you really want this, you can have AT2 allow itself during setup with the environment variable `FTUE_ALLOW_HOST` ... set that to your AuthThingie 2 domain

### Traefik Configuration

Once you've completed setup, you will have to create the Traefik Forward Auth config file, which will look like:

```yaml
http:
  middlewares:
    auththingie:
      forwardAuth:
        address: "http://auth:9000/auth"
```
And then tag every service you want to protect with 

```yaml
- traefik.http.routers.example.middlewares=auththingie@file
```

If you're not using Traefik, you'll have to figure this bit out on your own.

## Config File Structure

The config file should be named `auththingie2.yaml` and in the config directory (probably `/config`). The structure looks something like this:

```yaml
db:
  file: /config/at2.db
  kind: sqlite
security:
  redirects:
    allowed_domains:
      - example.com
  trusted_proxies:
    network:
      - "172.18.0.0/16"
rules:
  - name: /css* on test.example.com
    host_pattern: test.example.com
    path_pattern: /css*
    public: true
  - name: /colors* on test.example.com
    host_pattern: test.example.com
    path_pattern: /colors*
    permitted_roles:
      - color_role
server:
  auth_url: https://auth.example.com
  domain: example.com
  port: 9000
  secret_key: some-strong-secret-key-that-is-the-root-of-all-other-keys-make-this-strong
  # secret_key_path: /a/path/to/a/file/containing/the/secret     # either this or secret_key needs to be specified
```

* The `db` section describes your backing database. Right now the only `kind` we support is `sqlite` and `file` should point to your SQLite database.
* The `rules` section describes rules. Each rule should have a name. You also should have some matching like `host_pattern`, `path_pattern` (`*` wildcards supported!) or `source_address` (which should be a CIDR). Rules are matched in order top-down, first matched rule wins.
* The `server` section has some server configuration. The `auth_url` should be the URL that AuthThingie 2 lives at. `domain` should be the root domain (for example if you are protecting `a.example.com` and `b.example.com`, you should put `example.com`). `port` should be self-explanatory
* The `security` section has some security configuration. The one you're probably most interested in is putting your proxy server in to the `trusted_proxies` section. See the Trusted Proxy Configuration section below.


### Redirects Allowlist

All URIs that are protected must be allowlisted. If you do not put this entry (`security.redirects.allowed_domains`), we will default to the domain (and all subdomains) of whatveer you put for `server.domain`. Keep in mind that any domains listed in here also automatically allow subdomain matches at any level (e.g. `example.com` will allow `foo.example.com` and `bar.foo.example.com`). You can also set `security.redirects.allow_all` to disable this check BUT YOU DO SO AT YOUR OWN RISK.


### Trusted Proxy Configuration

Your setup might complain about no trusted proxy configurations. This is caused by a missing config. The short answer is that AuthThingie needs to know what the IP address of your proxy server (Traefik, in the usual case) is in order to be able to trust headers and info coming from it. If this section is not configured, **AuthThingie2 will not start up due to an unsafe configuration**. There are two ways to tell AuthThingie what it can trust

#### Docker Tagging

This is the recommended way of doing things (if you're using Docker). First, you have to mount the docker socket in to the AuthThingie container, usually by adding the following to your `docker-compose.yaml` file:

```yaml
volumes:
  - /var/run/docker.sock:/var/run/docker.sock:ro
```

Once you've done that, you can enable docker monitoring by setting `security.trusted_proxies.docker.enabled` to `true` in your AuthThingie config file. If you need to change the endpoint for the Docker socket, you can do that in the config file as well:

```yaml
security:
  trusted_proxies:
    docker:
      enabled: true
      endpoint: unix:///var/run/docker.sock # optional, only if not this default value
```

Once you've got that all squared away, you can just tag your Traefik container with the key `auththingie2.trusted_proxy` and the value `true`. AuthThingie will then trust data coming from that container and that container only.

#### Network Trust

If the above doesn't work for you, you can specify either an explicit IP address or a CIDR representing IPs to trust (or both!). This can be put in your config file under `security.trusted_proxies.network` which should be an array of your IPs and CIDRs. For example:

```yaml
security:
  trusted_proxies:
    network:
      - "172.18.0.0/16"
      - "127.0.0.1"
```

## Debug Signals

While AuthThingie2 is running (on a *nix OS), you can send signals to the process to enable some debugging information:

- `SIGUSR1` publishes `/debug` to anyone (including unauthenticated users). In normal operation, `/debug` has some configuation/build information that might be useful for debugging configurations and is only available to logged in admin users. `SIGUSR1` will make it availble to ANYONE. Restart the app to make `/debug` admin-only again.
- `SIGUSR2` enables debug logging in the logs

