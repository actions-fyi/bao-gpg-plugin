# OpenBao Plugin: GPG Secret Backend

A standalone secrets plugin for [OpenBao](https://github.com/openbao/openbao). It handles GPG
operations on data in transit, much like the
[transit secrets engine](https://openbao.org/docs/secrets/transit/) does: OpenBao holds the private
key, and data sent to the backend is not stored.

It signs, verifies and decrypts; it does not encrypt. Prefer the transit secrets engine unless you
have to work with tools that only understand GPG, such as apt.

This is a fork of [LeSuisse/vault-gpg-plugin](https://github.com/LeSuisse/vault-gpg-plugin), ported
from the HashiCorp Vault SDK to the OpenBao SDK. Beyond the port, it adds cleartext signatures
(`format=clearsign`), which is what an apt repository's `InRelease` file is.

## Setup

Each [release](https://github.com/actions-fyi/bao-gpg-plugin/releases) carries the plugin in two
forms, both with build provenance attested (`gh attestation verify`):

- Archives of the `bao-gpg-plugin` binary, one per platform.
- A container image, `ghcr.io/actions-fyi/bao-gpg-plugin`, built with [ko](https://ko.build): the
  binary on a busybox base, at `/ko-app/bao-gpg-plugin`, which is the image's entrypoint. OpenBao
  can load a plugin from such an image; see its [plugin documentation](https://openbao.org/docs/plugins/).

Or build it:

```bash
CGO_ENABLED=0 go build -trimpath -o bao-gpg-plugin .
```

With the binary in OpenBao's plugin directory, register and mount it:

```bash
bao plugin register -sha256="$(sha256sum bao-gpg-plugin | cut -d' ' -f1)" secret bao-gpg-plugin
```

```bash
bao secrets enable -path=gpg bao-gpg-plugin
```

Once mounted, the plugin exposes [this HTTP API](docs/http-api.md).

## Signing an apt repository

Generated keys are RSA only (`key_bits` from 2048 to 4096); an existing armored private key of
another type can be imported with `generate=false`.

```bash
bao write gpg/keys/release real_name="Example Archive" email=archive@example.com key_bits=4096 exportable=false
```

`Release.gpg`, the detached signature:

```bash
bao write -field=signature gpg/sign/release input="$(base64 -w0 Release)" format=ascii-armor > Release.gpg
```

`InRelease`, the cleartext signature:

```bash
bao write -field=signature gpg/sign/release input="$(base64 -w0 Release)" format=clearsign > InRelease
```

The public key for clients is the `public_key` field of `bao read gpg/keys/release`.

## Locking it down

The mount also exposes `decrypt`, `show-session-key` and `export`. A key that only signs releases
should be created with `exportable=false`, and the policy of whatever signs should allow nothing
but that:

```hcl
path "gpg/sign/release" {
  capabilities = ["update"]
}
```

Add `gpg/sign/release/*` only if the hash algorithm is passed in the URL.

## License

MIT, see [LICENSE](LICENSE). Copyright of the original work remains with its author, Thomas Gerbet.
