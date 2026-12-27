# Retry and caller-deadline requalification

At `e36353e1`, 56 fresh legacy-original, original, stock and observer
processes reran the frozen schedule on the full `68dc24e0` crate tree.
The typed report binds the current deadline parent and actual retry
endpoints, late reply ordering, caller deadlines and shared ownership.

```sh
python3 -B tools/reference/verify_waiter_retry_deadlines.py
```

Two earlier captures were excluded: second-caller sends at 1,103.9232 ms
and 1,115.0213 ms exceeded the frozen 1,100 ms timing bound. The complete
isolated capture passed unchanged bounds. No failed rows were promoted.
Raw logs remain private. Independent review and full slice acceptance
remain open.
