# pyopenssl-psk

Add PSK support to pyOpenSSL.

**Note:** Python's standard-library [`ssl` PSK callbacks](https://docs.python.org/3/library/ssl.html#ssl.SSLContext.set_psk_client_callback) were added in Python 3.13. This package provides a separate [PyOpenSSL API](https://www.pyopenssl.org/en/stable/api/ssl.html#OpenSSL.SSL.Context) and supports Python 3.9+.

## Installation

```
$ pip install pyopenssl-psk
```

## API

These methods extend [PyOpenSSL's `Context`](https://www.pyopenssl.org/en/stable/api/ssl.html#OpenSSL.SSL.Context); they are not drop-in replacements for Python's [standard-library PSK callbacks](https://docs.python.org/3/library/ssl.html#ssl.SSLContext.set_psk_client_callback). They use a PyOpenSSL `Connection`, `bytes`, and OpenSSL's [legacy PSK callbacks](https://docs.openssl.org/3.5/man3/SSL_CTX_set_psk_client_callback/).

### Patch Method

- `patch_context()`

  Add PSK related methods to the `OpenSSL.SSL.Context` class.
  It does not expose OpenSSL's separate [session-based PSK callbacks](https://docs.openssl.org/3.5/man3/SSL_CTX_set_psk_client_callback/) for TLS 1.3.

```python
from openssl_psk import patch_context

patch_context()
```

### Server Methods

- `Context.use_psk_identity_hint(hint: bytes) -> None` ([docs](https://www.openssl.org/docs/manmaster/man3/SSL_CTX_use_psk_identity_hint.html)) ([stdlib `identity_hint` parameter](https://docs.python.org/3/library/ssl.html#ssl.SSLContext.set_psk_server_callback))

  Set the server PSK identity hint.
  Unlike the standard-library API, this is a separate method and takes `bytes`;
  the standard library takes a `str | None` hint in `set_psk_server_callback()`.

- `Context.set_psk_server_callback(callback: server_callback) -> None` ([docs](https://www.openssl.org/docs/manmaster/man3/SSL_CTX_set_psk_server_callback.html)) ([stdlib ssl](https://docs.python.org/3/library/ssl.html#ssl.SSLContext.set_psk_server_callback))
  
  Set a callback to populate the server PSK.

  `server_callback(connection: Connection, client_identity: bytes) -> psk: bytes`

  User provided callback function to populate the connection PSK.
  The standard-library callback receives only a `str | None` identity and
  returns a bytes-like PSK.

```python
from OpenSSL.SSL import Context, Connection, TLSv1_2_METHOD

PSK_MAP = {
    b"pre_shared_key_identity": b"pre_shared_key",
}


def server_callback(conn, client_identity):
    return PSK_MAP[client_identity]


ctx = Context(TLSv1_2_METHOD)
ctx.set_cipher_list(b"PSK")
ctx.use_psk_identity_hint(b"pre_shared_key_identity_hint")
ctx.set_psk_server_callback(server_callback)
server = Connection(ctx)
```

### Client Methods

- `Context.set_psk_client_callback(callback: client_callback) -> None` ([docs](https://www.openssl.org/docs/manmaster/man3/SSL_CTX_set_psk_client_callback.html)) ([stdlib ssl](https://docs.python.org/3/library/ssl.html#ssl.SSLContext.set_psk_client_callback))

  Set a callback to populate the client PSK identity and PSK.
  
  `client_callback(connection: Connection, identity_hint: bytes) -> tuple(psk_identity: bytes, psk: bytes)`

  User provided callback function to populate the connection PSK identity and PSK.
  The standard-library callback receives only a `str | None` hint and returns
  a `str | None` identity with a bytes-like PSK.

```python
from OpenSSL.SSL import Context, Connection, TLSv1_2_METHOD


def client_callback(conn, identity_hint):
    return (b"pre_shared_key_identity", b"pre_shared_key")


ctx = Context(TLSv1_2_METHOD)
ctx.set_cipher_list(b"PSK")
ctx.set_psk_client_callback(client_callback)
client = Connection(ctx)
```

See `OpenSSL.SSL` [documentation](https://www.pyopenssl.org/en/stable/api/ssl.html) for more information.
