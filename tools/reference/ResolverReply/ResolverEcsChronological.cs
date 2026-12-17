using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using DnsServerCore;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static class ResolverEcsChronological
{
    public static async Task CaptureAsync(JsonElement spec, string config, object assemblies)
    {
        string name = spec.GetProperty("name").GetString()!;
        ushort firstId = spec.GetProperty("first_id").GetUInt16();
        ushort udpLimit = spec.GetProperty("udp_limit").GetUInt16();
        uint ttl = spec.GetProperty("ttl").GetUInt32();
        var endpoint = IPEndPoint.Parse(spec.GetProperty("server").GetString()!);
        var peerEndpoint = IPEndPoint.Parse(spec.GetProperty("peer").GetString()!);
        var clientEndpoint = IPEndPoint.Parse(spec.GetProperty("client").GetString()!);
        var question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var peer = new UdpClient(peerEndpoint);
        using var control = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var client = new UdpClient(clientEndpoint);
        client.Connect(endpoint);

        await using var log = new LogManager(true, config);
        await using var server = new DnsServer(config, config, endpoint, log, "fixture.example");
        server.Recursion = DnsServerRecursion.Allow;
        server.EnableCachePrefetch = server.ServeStale = server.DnssecValidation = false;
        server.EDnsClientSubnet = true;
        server.EDnsClientSubnetIPv4PrefixLength = spec.GetProperty("max_source").GetByte();
        server.ForwarderRetries = 1;
        server.ForwarderTimeout = 1000;
        server.ClientTimeout = 1000;
        server.UdpPayloadSize = udpLimit;
        server.Forwarders = [new NameServerAddress(peerEndpoint)];
        server.CacheZoneManager.MinimumRecordTtl = 0;
        await server.StartAsync(true);

        byte[] marker = [0x73, 0x35, 0x7a];
        await control.SendAsync(marker, peerEndpoint, timeout.Token);
        var observedControl = await peer.ReceiveAsync(timeout.Token);
        if (!observedControl.Buffer.AsSpan().SequenceEqual(marker) ||
            !observedControl.RemoteEndPoint.Equals(control.Client.LocalEndPoint))
            throw new InvalidDataException("Chronological ECS peer observer control failed");
        Task<UdpReceiveResult> peerPending = peer.ReceiveAsync(timeout.Token).AsTask();

        var rows = new List<object>();
        int index = 0;
        foreach (var step in spec.GetProperty("steps").EnumerateArray())
        {
            ushort id = checked((ushort)(firstId + index));
            var clientEcs = step.GetProperty("client_ecs");
            var clientAddress = IPAddress.Parse(clientEcs.GetProperty("address").GetString()!);
            byte clientSource = clientEcs.GetProperty("source").GetByte();
            var request = new DnsDatagram(id, false, DnsOpcode.StandardQuery,
                false, false, true, false, false, false, DnsResponseCode.NoError,
                [question], udpPayloadSize: udpLimit,
                options: EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(clientSource, 0, clientAddress));
            byte[] requestWire = Write(request);
            await client.SendAsync(requestWire, timeout.Token);
            Task<UdpReceiveResult> clientPending = client.ReceiveAsync(timeout.Token).AsTask();
            UdpReceiveResult? observedPeer = null;
            byte[]? peerReplyWire = null;
            if (await Task.WhenAny(clientPending, peerPending) == peerPending)
            {
                observedPeer = await peerPending;
                var upstream = Read(observedPeer.Value.Buffer);
                if (upstream.IsResponse || !upstream.Question.Single().Equals(question))
                    throw new InvalidDataException("Chronological ECS upstream query differs");
                var peerReply = step.GetProperty("peer_reply");
                var answer = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN,
                    ttl, new DnsARecordData(IPAddress.Parse(peerReply.GetProperty("answer").GetString()!)));
                var ecs = peerReply.GetProperty("ecs");
                var options = ecs.ValueKind == JsonValueKind.Null ? null
                    : EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(
                        ecs.GetProperty("source").GetByte(), ecs.GetProperty("scope").GetByte(),
                        IPAddress.Parse(ecs.GetProperty("address").GetString()!));
                var response = new DnsDatagram(upstream.Identifier, true, DnsOpcode.StandardQuery,
                    false, false, upstream.RecursionDesired, true, false, false,
                    DnsResponseCode.NoError, upstream.Question, [answer],
                    udpPayloadSize: options is null ? ushort.MinValue : udpLimit, options: options);
                peerReplyWire = Write(response);
                await peer.SendAsync(peerReplyWire, observedPeer.Value.RemoteEndPoint, timeout.Token);
                peerPending = peer.ReceiveAsync(timeout.Token).AsTask();
            }
            var clientPacket = await clientPending;
            var clientResponse = Read(clientPacket.Buffer);
            if (!clientPacket.RemoteEndPoint.Equals(endpoint) || clientResponse.Identifier != id ||
                !clientResponse.IsResponse || !clientResponse.Question.Single().Equals(question))
                throw new InvalidDataException("Chronological ECS client reply differs");
            var quiet = Task.Delay(spec.GetProperty("quiet_ms").GetInt32(), timeout.Token);
            if (peerPending.IsCompleted || await Task.WhenAny(peerPending, quiet) != quiet)
                throw new InvalidDataException("Chronological ECS peer request arrived during quiet window");
            var stored = new List<DnsResourceRecord>();
            server.CacheZoneManager.ListAllRecords(name, stored);
            rows.Add(new {
                id = step.GetProperty("id").GetString(), query_id = id,
                query_hex = Convert.ToHexStringLower(requestWire),
                response_hex = Convert.ToHexStringLower(clientPacket.Buffer),
                response_address = (clientResponse.Answer.SingleOrDefault(record => record.Type == DnsResourceRecordType.A)?.RDATA
                    as DnsARecordData)?.Address.ToString(),
                response_scope = clientResponse.GetEDnsClientSubnetOption()?.ScopePrefixLength,
                peer_requests = observedPeer is null ? 0 : 1,
                peer_query_hex = observedPeer is null ? null : Convert.ToHexStringLower(observedPeer.Value.Buffer),
                peer_query_ecs = observedPeer is null ? null : Read(observedPeer.Value.Buffer).GetEDnsClientSubnetOption()?.ToString(),
                peer_requester = observedPeer?.RemoteEndPoint.ToString(),
                peer_response_hex = peerReplyWire is null ? null : Convert.ToHexStringLower(peerReplyWire),
                cache = stored.Where(record => record.Type == DnsResourceRecordType.A)
                    .Select(record => new {
                        scope = record.Tag?.GetType().GetProperty("EDnsClientSubnet")?.GetValue(record.Tag)?.ToString(),
                        address = (record.RDATA as DnsARecordData)?.Address.ToString(),
                        expired = record.IsExpired(false),
                    }).OrderBy(record => record.scope, StringComparer.Ordinal).ToArray(),
            });
            index++;
        }
        await server.StopAsync();
        Console.WriteLine(JsonSerializer.Serialize(new {
            process = Environment.ProcessId, runtime = Environment.Version.ToString(),
            culture = CultureInfo.CurrentCulture.Name, assemblies,
            case_id = spec.GetProperty("case").GetString(), path = "DnsServer UDP/chronological peer fill",
            peer_observer_control = true, quiet_window_ms = spec.GetProperty("quiet_ms").GetInt32(),
            forwarder_peer = peerEndpoint.ToString(), rows,
        }));
    }

    private static byte[] Write(DnsDatagram datagram)
    {
        using var stream = new MemoryStream();
        datagram.WriteTo(stream);
        return stream.ToArray();
    }

    private static DnsDatagram Read(byte[] data)
    {
        using var stream = new MemoryStream(data);
        var datagram = DnsDatagram.ReadFrom(stream);
        if (stream.Position != stream.Length)
            throw new InvalidDataException("Unconsumed chronological ECS packet bytes");
        return datagram;
    }
}
