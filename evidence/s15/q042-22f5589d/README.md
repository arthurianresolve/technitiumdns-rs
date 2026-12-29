# Q042 before the UDP admission fix

At `22f5589d` the [60-process comparison](summary.json) checked 65,070
replies. Each of the 50 experimental processes left one request unanswered
at the per-IP boundary and one at the global boundary. Each recovered.
The [startup and shutdown controls](controls.json) exercised all ten modes.
The [first](held-a.json) and [second](held-b.json) downstream runs used
the same Rust executable and managed Technitium host as this comparison.

Two [UDP](udp/build-environment.json) and two [multi-transport](encrypted-and-tcp/build-environment.json)
runs verified 4,000 additional reads with no upstream activity. The
[UDP](udp/negative-control.txt) and [TCP](encrypted-and-tcp/negative-control.txt)
injections each reached the peer at sample 50 and failed as expected.

See the [repeat after the fix](../q042-7212323b/README.md) for reproduction,
scope and the distinction between held requests and ready bursts.
