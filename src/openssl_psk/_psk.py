import warnings
from functools import wraps

from OpenSSL import SSL


def _fallback_openssl_assert(ok):
    if not ok:
        # Avoid leaving this failure in OpenSSL's error queue for a later call.
        SSL._lib.ERR_clear_error()
        raise SSL.Error("Failed to set the PSK identity hint.")


# _openssl_assert is private, so retain a fallback for releases that omit it.
try:
    _openssl_assert = SSL._openssl_assert
except AttributeError:
    _openssl_assert = _fallback_openssl_assert


def _text_to_bytes_and_warn(label, value):
    if isinstance(value, str):
        warnings.warn(
            f"str for {label} is no longer accepted, use bytes",
            DeprecationWarning,
            stacklevel=3,
        )
        return value.encode("utf-8")
    return value


def _record_callback_exception(conn, error):
    # Older PyOpenSSL versions lack this queue; returning 0 still fails the handshake.
    callback_problems = getattr(conn, "_callback_problems", None)
    if callback_problems is not None:
        callback_problems.append(error)


def _run_psk_server_callback(callback, conn, identity, psk, max_psk_len):
    client_identity = SSL._ffi.string(identity)

    # An empty PSK signals a failed handshake.
    psk_str = callback(conn, client_identity)
    psk_str = _text_to_bytes_and_warn("psk", psk_str)

    if not isinstance(psk_str, bytes):
        raise TypeError("Client PSK must be a bytestring.")

    psk_str_len = len(psk_str)
    if psk_str_len > max_psk_len:
        raise ValueError("PSK is longer than the maximum allowed length.")

    SSL._ffi.memmove(psk, psk_str, psk_str_len)
    return psk_str_len


def _run_psk_client_callback(
    callback,
    conn,
    hint,
    identity,
    max_identity_len,
    psk,
    max_psk_len,
):
    if hint == SSL._ffi.NULL:
        identity_hint = b""
    else:
        identity_hint = SSL._ffi.string(hint)

    psk_identity, psk_str = callback(conn, identity_hint)

    psk_identity = _text_to_bytes_and_warn("psk_identity", psk_identity)
    if not isinstance(psk_identity, bytes):
        raise TypeError("Client PSK identity must be a bytestring.")

    psk_identity_len = len(psk_identity)
    if psk_identity_len > max_identity_len:
        raise ValueError("PSK identity is longer than the maximum allowed length.")

    psk_str = _text_to_bytes_and_warn("psk", psk_str)
    if not isinstance(psk_str, bytes):
        raise TypeError("Client PSK must be a bytestring.")

    psk_str_len = len(psk_str)
    if psk_str_len > max_psk_len:
        raise ValueError("PSK is longer than the maximum allowed length.")

    SSL._ffi.memmove(identity, psk_identity, psk_identity_len)
    SSL._ffi.memmove(psk, psk_str, psk_str_len)
    return psk_str_len


class _PskServerHelper:
    """
    Wrap a callback such that it can be used as a PSK server callback.
    """

    def __init__(self, callback):
        @wraps(callback)
        def wrapper(ssl, identity, psk, max_psk_len):
            conn = SSL.Connection._reverse_mapping[ssl]
            try:
                return _run_psk_server_callback(
                    callback,
                    conn,
                    identity,
                    psk,
                    max_psk_len,
                )
            except Exception as e:
                _record_callback_exception(conn, e)
                return 0

        self.callback = SSL._ffi.callback(
            "unsigned int(*)(SSL *, const char *, unsigned char *, unsigned int)",
            wrapper,
        )


class _PskClientHelper:
    """
    Wrap a callback such that it can be used as a PSK client callback.
    """

    def __init__(self, callback):
        @wraps(callback)
        def wrapper(ssl, hint, identity, max_identity_len, psk, max_psk_len):
            conn = SSL.Connection._reverse_mapping[ssl]
            try:
                return _run_psk_client_callback(
                    callback,
                    conn,
                    hint,
                    identity,
                    max_identity_len,
                    psk,
                    max_psk_len,
                )
            except Exception as e:
                _record_callback_exception(conn, e)
                return 0

        self.callback = SSL._ffi.callback(
            "unsigned int (*)(SSL *, const char *, char *, unsigned int, unsigned char *, unsigned int)",
            wrapper,
        )


def use_psk_identity_hint(self, hint):
    """
    Set the server PSK identity hint.

    :param bytes hint: server PSK identity hint

    """
    hint = _text_to_bytes_and_warn("hint", hint)

    if not isinstance(hint, bytes):
        raise TypeError("hint must be a byte string.")

    _openssl_assert(SSL._lib.SSL_CTX_use_psk_identity_hint(self._context, hint) == 1)


def set_psk_server_callback(self, callback):
    """
    Set a callback to populate the server PSK.

    :param callable callback:
        The callback function. It will be invoked with two
        arguments: the Connection, and a byte string containing the PSK
        identity from the client. The callback must return a byte string
        containing the server PSK that corresponds to the client PSK
        identity. If the callback raises an exception, a handshake error occurs.

    """
    if not callable(callback):
        raise TypeError("callback must be callable")

    self._psk_server_helper = _PskServerHelper(callback)
    self._psk_server_callback = self._psk_server_helper.callback
    SSL._lib.SSL_CTX_set_psk_server_callback(
        self._context,
        self._psk_server_callback,
    )


def set_psk_client_callback(self, callback):
    """
    Set a callback to populate the client PSK identity and PSK.

    :param callback:
        The callback function. It will be invoked with two
        arguments: the Connection, and a byte string containing the PSK
        identity hint from the server. The callback must return a two
        element tuple: a byte string containing the client PSK identity,
        and a byte string containing the client PSK. These byte strings
        will be sent to the server during a handshake.

    """
    if not callable(callback):
        raise TypeError("callback must be callable")

    self._psk_client_helper = _PskClientHelper(callback)
    self._psk_client_callback = self._psk_client_helper.callback
    SSL._lib.SSL_CTX_set_psk_client_callback(
        self._context,
        self._psk_client_callback,
    )


def patch_context():
    """
    Add PSK related methods to the `OpenSSL.SSL.Context` class.
    """
    try:
        SSL.Context.use_psk_identity_hint
    except AttributeError:
        SSL.Context.use_psk_identity_hint = use_psk_identity_hint
        SSL.Context.set_psk_server_callback = set_psk_server_callback
        SSL.Context.set_psk_client_callback = set_psk_client_callback
