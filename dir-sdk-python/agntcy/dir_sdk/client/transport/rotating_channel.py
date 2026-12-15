# Copyright AGNTCY Contributors (https://github.com/agntcy)
# SPDX-License-Identifier: Apache-2.0

"""A gRPC channel that follows X.509-SVID rotation.

``grpc.ssl_channel_credentials`` takes a fixed certificate, so a channel built
once keeps presenting the SVID it started with, and is rejected after SPIRE has
rotated it and the connection is re-established. ``RotatingChannel`` rebuilds
the underlying channel whenever the source reports an update, and routes every
call to the current one. Stubs created on it keep working across rotations.
"""

# ruff: noqa: ANN401  (proxies gRPC call objects, whose types are deliberately open)

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from typing import Any, Self

import grpc

_logger = logging.getLogger(__name__)

# A retired channel is closed only after this long, so that RPCs already
# running on it (streams in particular) are not cancelled by a rotation.
DEFAULT_RETIRE_AFTER_SECONDS = 600.0


class _Multicallable:
    """Resolves the current channel on every call, not when the stub is built."""

    def __init__(
        self,
        current: Callable[[], grpc.Channel],
        kind: str,
        method: str,
        kwargs: dict[str, Any],
    ) -> None:
        self._current = current
        self._kind = kind
        self._method = method
        self._kwargs = kwargs

    def _target(self) -> Any:
        return getattr(self._current(), self._kind)(self._method, **self._kwargs)

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        return self._target()(*args, **kwargs)

    def with_call(self, *args: Any, **kwargs: Any) -> Any:
        return self._target().with_call(*args, **kwargs)

    def future(self, *args: Any, **kwargs: Any) -> Any:
        return self._target().future(*args, **kwargs)


class RotatingChannel(grpc.Channel):
    """``grpc.Channel`` whose underlying channel is replaced on SVID rotation.

    Args:
        build: Builds a channel from the source's current X.509 material.
        material: Returns a comparable snapshot of that material; the channel is
            rebuilt only when the snapshot changes.
        subscribe: Registers a no-argument callback to run on each source update.
        on_close: Called once by :meth:`close`, to release the source.
        retire_after: Seconds a replaced channel stays open before it is closed.
    """

    def __init__(
        self,
        build: Callable[[], grpc.Channel],
        material: Callable[[], object],
        subscribe: Callable[[Callable[[], None]], None],
        on_close: Callable[[], None] | None = None,
        retire_after: float = DEFAULT_RETIRE_AFTER_SECONDS,
    ) -> None:
        self._build = build
        self._material = material
        self._on_close = on_close
        self._retire_after = retire_after
        self._lock = threading.Lock()
        self._closed = False
        self._retired: list[tuple[float, grpc.Channel]] = []
        self._seen = material()
        self._channel = build()
        subscribe(self._on_update)

    def _on_update(self) -> None:
        # Runs on the Workload API watcher thread; it must never raise.
        try:
            with self._lock:
                if self._closed:
                    return
                material = self._material()
                if material == self._seen:
                    return
                new = self._build()
                old, self._channel, self._seen = self._channel, new, material
                self._retired.append((time.monotonic(), old))
                expired = [
                    c
                    for t, c in self._retired
                    if time.monotonic() - t >= self._retire_after
                ]
                self._retired = [(t, c) for t, c in self._retired if c not in expired]
            for channel in expired:
                channel.close()
            _logger.info("X.509-SVID rotated; using a new channel")
        except Exception:
            _logger.exception(
                "Failed to follow X.509-SVID rotation; keeping the previous channel"
            )

    def _current(self) -> grpc.Channel:
        with self._lock:
            return self._channel

    def subscribe(self, callback: Any, try_to_connect: bool = False) -> None:
        self._current().subscribe(callback, try_to_connect)

    def unsubscribe(self, callback: Any) -> None:
        self._current().unsubscribe(callback)

    def unary_unary(self, method: str, **kwargs: Any) -> Any:
        return _Multicallable(self._current, "unary_unary", method, kwargs)

    def unary_stream(self, method: str, **kwargs: Any) -> Any:
        return _Multicallable(self._current, "unary_stream", method, kwargs)

    def stream_unary(self, method: str, **kwargs: Any) -> Any:
        return _Multicallable(self._current, "stream_unary", method, kwargs)

    def stream_stream(self, method: str, **kwargs: Any) -> Any:
        return _Multicallable(self._current, "stream_stream", method, kwargs)

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            channels = [self._channel, *(c for _, c in self._retired)]
            self._retired = []
        if self._on_close is not None:
            self._on_close()
        for channel in channels:
            channel.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
