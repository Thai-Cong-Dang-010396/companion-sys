from __future__ import annotations

import asyncio
import sys
from typing import Any


def enable_windows_vt_console() -> None:
    """Enables ANSI VT100 escape processing on Windows Console handles to avoid raw '←[32m' sequences."""
    if sys.platform != "win32":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
        for std_handle in (-11, -12):  # STD_OUTPUT_HANDLE, STD_ERROR_HANDLE
            handle = kernel32.GetStdHandle(std_handle)
            if handle in (0, -1):
                continue
            mode = ctypes.c_uint32()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                kernel32.SetConsoleMode(
                    handle, mode.value | ENABLE_VIRTUAL_TERMINAL_PROCESSING
                )
    except Exception:
        pass


def install_windows_proactor_exception_filter(
    loop: asyncio.AbstractEventLoop | None = None,
) -> None:
    """
    Suppresses harmless WinError 10054/10053/995 ConnectionResetError tracebacks
    from asyncio's _ProactorBasePipeTransport._call_connection_lost on Python 3.10 Windows
    when a browser/TLS client abruptly closes a connection.
    """
    if sys.platform != "win32":
        return

    try:
        target_loop = loop or asyncio.get_running_loop()
    except RuntimeError:
        return

    if getattr(target_loop, "_ogk_proactor_filter_installed", False):
        return

    previous_handler = target_loop.get_exception_handler()

    def _filtered_handler(
        ev_loop: asyncio.AbstractEventLoop, context: dict[str, Any]
    ) -> None:
        exc = context.get("exception")
        message = str(context.get("message") or "")
        winerr = getattr(exc, "winerror", None)
        if isinstance(exc, ConnectionResetError) or (
            isinstance(exc, OSError) and winerr in (10053, 10054, 995)
        ):
            if (
                "_call_connection_lost" in message
                or "_ProactorBasePipeTransport" in repr(context.get("handle"))
                or isinstance(exc, ConnectionResetError)
            ):
                return

        if previous_handler is not None:
            previous_handler(ev_loop, context)
        else:
            ev_loop.default_exception_handler(context)

    target_loop.set_exception_handler(_filtered_handler)
    setattr(target_loop, "_ogk_proactor_filter_installed", True)
