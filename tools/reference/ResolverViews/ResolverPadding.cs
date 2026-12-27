using System.Buffers.Binary;
using System.Text.Json;
using DnsServerCore;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static class ResolverPadding
{
    private static bool Enabled(JsonElement trial) =>
        trial.TryGetProperty("pad_peer_response", out var enabled) && enabled.GetBoolean();

    public static bool ObserveCache(JsonElement spec) =>
        spec.TryGetProperty("observe_padding_cache", out var enabled) && enabled.GetBoolean();

    // Build the OPT payload after serialization so a one-byte EDE reaches
    // the pinned server unchanged, without passing through a typed EDE writer.
    public static byte[] Reply(byte[] wire, JsonElement trial)
    {
        byte[] options;
        if (trial.TryGetProperty("reply_options_hex", out var raw))
        {
            if (Enabled(trial) || raw.GetString() is not { Length: > 0 and <= 1024 } hex)
                throw new InvalidDataException("Invalid synthetic peer options");
            options = Convert.FromHexString(hex);
        }
        else if (Enabled(trial))
        {
            options = new byte[4 + 31];
            BinaryPrimitives.WriteUInt16BigEndian(options, 12);
            BinaryPrimitives.WriteUInt16BigEndian(options.AsSpan(2), 31);
        }
        else
            return wire;

        if (wire.Length < 12 || BinaryPrimitives.ReadUInt16BigEndian(wire.AsSpan(10)) != 0)
            throw new InvalidDataException("Expected a reply without additional records");
        var result = new byte[wire.Length + 11 + options.Length];
        wire.CopyTo(result, 0);
        BinaryPrimitives.WriteUInt16BigEndian(result.AsSpan(10), 1);
        var opt = result.AsSpan(wire.Length);
        BinaryPrimitives.WriteUInt16BigEndian(opt[1..], 41);
        BinaryPrimitives.WriteUInt16BigEndian(opt[3..], 1232);
        BinaryPrimitives.WriteUInt16BigEndian(opt[9..], checked((ushort)options.Length));
        options.CopyTo(opt[11..]);
        return result;
    }

    public static object Snapshot(DnsServer server, string owner, string phase, int peerRequests)
    {
        var records = new List<DnsResourceRecord>();
        server.CacheZoneManager.ListAllRecords(owner, records);
        return new {
            phase, peer_requests = peerRequests,
            records = records.Select(record => new {
                name = record.Name,
                type = (int)record.Type,
                data = record.RDATA.ToString(),
                ttl = record.TTL,
                address = record.RDATA is DnsARecordData address ? address.Address.ToString() : null,
            }).OrderBy(record => record.name, StringComparer.Ordinal).ThenBy(record => record.type).ToArray(),
        };
    }
}
