"""An asyncio loop whose listeners survive port scans on Windows.

The stock Windows loop closes a listening socket for good when a client resets
the connection before it is accepted (WinError 64). Scanners do that all the
time, so a single scan would silently take the whole company offline.
"""
from __future__ import annotations

import asyncio
import sys

if sys.platform == "win32":

    class CompanyLoop(asyncio.ProactorEventLoop):
        def _start_serving(self, protocol_factory, sock, sslcontext=None, server=None,
                           backlog=100, ssl_handshake_timeout=None, ssl_shutdown_timeout=None):
            def accept_next(done=None):
                if done is not None:
                    try:
                        conn, addr = done.result()
                    except asyncio.CancelledError:
                        sock.close()
                        return
                    except OSError:
                        pass            # that one client went away; keep listening
                    else:
                        protocol = protocol_factory()
                        if sslcontext is not None:
                            self._make_ssl_transport(
                                conn, protocol, sslcontext, server_side=True,
                                extra={"peername": addr}, server=server,
                                ssl_handshake_timeout=ssl_handshake_timeout,
                                ssl_shutdown_timeout=ssl_shutdown_timeout)
                        else:
                            self._make_socket_transport(
                                conn, protocol, extra={"peername": addr}, server=server)
                if self.is_closed() or sock.fileno() == -1:
                    return
                try:
                    pending = self._proactor.accept(sock)
                except OSError:
                    if sock.fileno() != -1:
                        self.call_later(0.05, accept_next)
                    return
                self._accept_futures[sock.fileno()] = pending
                pending.add_done_callback(accept_next)

            self.call_soon(accept_next)
else:
    CompanyLoop = asyncio.SelectorEventLoop


# Ordinary disconnects that asyncio reports through the exception handler.
_ROUTINE_WINERRORS = {64, 995, 1236, 10038, 10053, 10054}


def quiet_disconnects(loop: asyncio.AbstractEventLoop, context: dict) -> None:
    exc = context.get("exception")
    if isinstance(exc, (ConnectionError, TimeoutError)):
        return
    if isinstance(exc, OSError) and getattr(exc, "winerror", None) in _ROUTINE_WINERRORS:
        return
    if type(exc).__name__ in ("SSLError", "SSLZeroReturnError", "SSLEOFError"):
        return
    recorder = getattr(loop, "unexpected_errors", None)
    if recorder is not None:
        recorder.append(f"{context.get('message')}: {exc!r}")
    loop.default_exception_handler(context)
