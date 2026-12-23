using System.Buffers.Binary;
using System.Text.Json;
using DnsServerCore;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static class ResolverPadding
{
    public static bool Enabled(JsonElement trial) =>
        trial.TryGetProperty("pad_peer_response", out var enabled) && enabled.GetBoolean();

    public static bool ObserveCache(JsonElement spec) =>
        spec.TryGetProperty("observe_padding_cache", out var enabled) && enabled.GetBoolean();

    public static byte[] Reply(byte[] wire, bool enabled)
    {
        if (!enabled)
            return wire;
        if (wire.Length < 12 || BinaryPrimitives.ReadUInt16BigEndian(wire.AsSpan(10)) != 0)
            throw new InvalidDataException("Padding peer requires a reply without additional records");
        int padding = (128 - (wire.Length + 15) % 128) % 128;
        var result = new byte[wire.Length + 15 + padding];
        wire.CopyTo(result, 0);
        BinaryPrimitives.WriteUInt16BigEndian(result.AsSpan(10), 1);
        var opt = result.AsSpan(wire.Length);
        BinaryPrimitives.WriteUInt16BigEndian(opt[1..], 41);
        BinaryPrimitives.WriteUInt16BigEndian(opt[3..], 1232);
        BinaryPrimitives.WriteUInt16BigEndian(opt[9..], (ushort)(padding + 4));
        BinaryPrimitives.WriteUInt16BigEndian(opt[11..], 12);
        BinaryPrimitives.WriteUInt16BigEndian(opt[13..], (ushort)padding);
        return result;
    }

    public static object Snapshot(DnsServer server, string owner, string phase)
    {
        var records = new List<DnsResourceRecord>();
        server.CacheZoneManager.ListAllRecords(owner, records);
        return new {
            phase,
            records = records.Select(record => new {
                name = record.Name,
                type = (int)record.Type,
                ttl = record.TTL,
                address = record.RDATA is DnsARecordData address ? address.Address.ToString() : null,
            }).OrderBy(record => record.name, StringComparer.Ordinal).ThenBy(record => record.type).ToArray(),
        };
    }
}
