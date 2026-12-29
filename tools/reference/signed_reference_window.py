"""Schedule the signed reference host without spending a read window on startup."""

import json
import sys
import time


SECOND = 10**9
MAX_ATTEMPTS = 3


class MissedWindow(ValueError):
    """The measured exchange fell outside its declared UTC interval."""


def check_window(reply, second, *, late=None):
    """Require the whole exchange in one second and, for expiration, one half."""
    start, end = reply['before_ns'], reply['after_ns']
    if end < start:
        raise ValueError('reference clock moved backwards')
    if start // SECOND != second or end // SECOND != second:
        raise MissedWindow(f"signature boundary missed at {reply['phase']}: {start}..{end} for {second}")
    # Convert.ToUInt32 rounds UTC at the half-second boundary. A read touching
    # the midpoint cannot distinguish the two expiration controls.
    midpoint = second * SECOND + SECOND // 2
    if late is not None and (start <= midpoint if late else end >= midpoint):
        raise MissedWindow(f'reference expiration read crossed {midpoint}: {start}..{end}')


def timed_trial(output, index, label, prepare, run):
    """Repeat only a missed window, with a fresh anchor and process each time.

    Keep rejected attempts in the private capture directory. Return the exact
    inputs used by the successful reference process for the paired Rust run.
    """
    for attempt in range(1, MAX_ATTEMPTS + 1):
        # Give the host at least a full second to load the new trust anchor.
        data = prepare(time.time_ns() // SECOND + 2)
        try:
            return run(data), data
        except MissedWindow as error:
            folder = output / str(index)
            rejected = output / f'{index}-missed-{attempt}'
            if folder.exists():
                folder.rename(rejected)
            else:
                # The reporting-off daemon has no per-trial working directory.
                rejected.mkdir()
            details = dict(index=index, label=label, attempt=attempt, reason=str(error))
            (rejected / 'window.json').write_text(json.dumps(details) + '\n')
            print(f'{rejected.name} {label}: {error}', file=sys.stderr, flush=True)
            if attempt == MAX_ATTEMPTS:
                raise
