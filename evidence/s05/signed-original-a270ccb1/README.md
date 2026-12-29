# Signed reference replay at `a270ccb1`

The Q040 and Q027 schedules use the original server and library revisions
checked by [the collector](../../../tools/reference/capture_signed_original.py).
The ordinary Rust corpus and lifetime comparisons use the [stock build](../denial-corpus-6e772bdb/build.json).
Original observations and candidate observations are stored separately.

Both independent .NET 10.0.405 builds produced the same driver SHA-256,
`9a229010657beb4afd7a4c930c5530c660f982336b3f1a04eb4df989bb3016d3`.
Building under a Git checkout embeds its revision in the assembly metadata.
The C# source, project and four referenced assemblies matched the prior capture.
A control build outside the Git checkout reproduced the previous driver
byte for byte at `05fb9b81a7aa4648205f1098c7f896d96ad5b1d6ae67e41d8baefcdc065f91bd`.
The original reports at [ff1933d3](../signed-original-ff1933d3/) remain pinned.

Independent review and the existing Q040 compatibility findings remain open.
