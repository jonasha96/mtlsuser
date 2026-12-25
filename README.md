# mTLS User Authentication

A Traefik middleware that forwards a username from a verified mTLS client certificate.
For example, the URI subject alternative name (SAN) `urn:mtls:user:alice` becomes
`X-Remote-User: alice`, replacing any values supplied by the client.

With the defaults below, the middleware returns **403 Forbidden** if the request
lacks a verified client certificate, the certificate has zero or multiple matching
URI SANs, or the username is empty or invalid. Unrelated SANs are ignored.

| Option | Default | Purpose |
| --- | --- | --- |
| `headerName` | `X-Remote-User` | Header sent to the backend. Use only ASCII letters, digits, hyphens (`-`) and underscores (`_`). Choose a dedicated identity header that does not conflict with existing HTTP headers or middleware. |
| `uriPrefix` | `urn:mtls:user:` | Literal prefix removed from the matching URI |
| `usernameRegex` | `[a-zA-Z0-9]+` | Go regular expression that must match the entire username. |

Set `usernameRegex: ""` to disable the regex check. The certificate must still
contain exactly one matching URI SAN, and the username must be nonempty with
no leading or trailing whitespace.

## Traefik setup

Replace `<version>` with a published version of `github.com/jonasha96/mtlsuser`
from the [Traefik Plugin Catalog](https://plugins.traefik.io/), including the leading `v`.
Restart Traefik after saving both files to [download and load the plugin](https://github.com/traefik/plugindemo#usage).

```yaml
# traefik.yml (static)
entryPoints:
  websecure:
    address: ":443"
experimental:
  plugins:
    mtlsuser:
      moduleName: github.com/jonasha96/mtlsuser
      version: "<version>"
providers:
  file:
    filename: /etc/traefik/dynamic.yml
```

Replace the hostname, backend URL and certificate paths with your own.

```yaml
# /etc/traefik/dynamic.yml
tls:
  certificates:
    - certFile: /certs/server.crt
      keyFile: /certs/server.key
  options:
    mtls:
      clientAuth:
        caFiles: [/certs/client-ca.crt]
        clientAuthType: RequireAndVerifyClientCert

http:
  routers:
    app:
      rule: "Host(`app.example.com`)"
      entryPoints: [websecure]
      tls:
        options: mtls
      middlewares: [identity]
      service: app
  middlewares:
    identity:
      plugin:
        mtlsuser:
          headerName: X-Remote-User
          uriPrefix: "urn:mtls:user:"
          usernameRegex: '[a-zA-Z0-9]+'
  services:
    app:
      loadBalancer:
        servers:
          - url: http://app:8080
```

[Traefik verifies the client certificate](https://doc.traefik.io/traefik/reference/routing-configuration/http/tls/tls-options/#client-authentication-mtls)
during the TLS handshake, before the middleware runs. Trust only CAs that control
who can claim each username. If the backend trusts the identity header, block
direct access to the backend and apply this middleware to every route that reaches it.
