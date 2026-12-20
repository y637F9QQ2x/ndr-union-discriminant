from __future__ import annotations

import pytest

from ndr_union_discriminant.core.errors import (AnalysisCancelled, LimitError, ParseError, cancel_poll)


def test_parse_error_message_and_offset():
    err = ParseError("bad")
    assert err.message == "bad" and err.offset is None and str(err) == "bad"
    err = ParseError("bad", 0x40)
    assert err.offset == 0x40 and "0x40" in str(err)


def test_limit_error_is_a_parse_error():
    assert issubclass(LimitError, ParseError)
    assert isinstance(LimitError("too big", 1), ParseError)


def test_cancel_poll_without_callback_is_none():
    assert cancel_poll(None) is None


def test_cancel_poll_raises_when_cancelled():
    tick = cancel_poll(lambda: True, "stop now", interval=0)
    with pytest.raises(AnalysisCancelled, match="stop now"):
        tick()


def test_cancel_poll_does_not_raise_while_not_cancelled():
    tick = cancel_poll(lambda: False, interval=0)
    tick()  # no exception
