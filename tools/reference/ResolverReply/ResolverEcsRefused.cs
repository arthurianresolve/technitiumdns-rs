using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using DnsServerCore;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static class ResolverEcsRefused
{
    public static async Task CaptureAsync(JsonElement spec, string config, object assemblies)
    {
        string name = spec.GetProperty("name").GetString()!;
        ushort firstId = spec.GetProperty("first_id").GetUInt16();
        ushort limit = spec.GetProperty("udp_limit").GetUInt16();
        int observationMs = spec.GetProperty("observation_ms").GetInt32();
        uint ttl = spec.GetProperty("ttl").GetUInt32();
        var clientAddress = IPAddress.Parse(spec.GetProperty("client_address").GetString()!);
        byte clientSource = spec.GetProperty("client_source").GetByte();
        var answerAddress = IPAddress.Parse(spec.GetProperty("answer").GetString()!);
        var question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
        var endpoint = new IPEndPoint(IPAddress.Loopback, 54058);
        var peerEndpoint = new IPEndPoint(IPAddress.Parse("127.0.0.11"), 53011);
        using var peer = new UdpClient(peerEndpoint);
        using var control = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var client = new UdpClient(new IPEndPoint(IPAddress.Parse("127.0.0.31"), 0));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        control.Connect(peerEndpoint);
        client.Connect(endpoint);

        await using var log = new LogManager(true, config);
        await using var server = new DnsServer(config, config, endpoint, log, "fixture.example");
        server.Recursion = DnsServerRecursion.Allow;
        server.EnableBlocking = server.EnableCachePrefetch = server.ServeStale = server.DnssecValidation = false;
        server.EDnsClientSubnet = true;
        server.EDnsClientSubnetIPv4PrefixLength = spec.GetProperty("max_source").GetByte();
        server.ForwarderRetries = 1;
        server.ForwarderTimeout = server.ClientTimeout = 1000;
        server.UdpPayloadSize = limit;
        server.Forwarders = [new NameServerAddress(peerEndpoint)];
        await server.StartAsync(true);

        byte[] marker = [0x73, 0x35, 0x72];
        await control.SendAsync(marker, timeout.Token);
        var observed = await peer.ReceiveAsync(timeout.Token);
        if (!observed.Buffer.AsSpan().SequenceEqual(marker) ||
            !observed.RemoteEndPoint.Equals(control.Client.LocalEndPoint))
            throw new InvalidDataException("ECS REFUSED peer observer control failed");

        Console.WriteLine(JsonSerializer.Serialize(new {
            process = Environment.ProcessId, runtime = Environment.Version.ToString(),
            culture = CultureInfo.CurrentCulture.Name, assemblies,
            path = "DnsServer UDP/Forwarder", case_id = spec.GetProperty("case").GetString(),
            peer_observer_control = true, max_source = server.EDnsClientSubnetIPv4PrefixLength,
            forwarder_peer = peerEndpoint.ToString(), observation_ms = observationMs,
        }));

        var pendingPeer = peer.ReceiveAsync(timeout.Token).AsTask();
        var rows = new List<object>();
        int peerRequests = 0;
        for (int index = 0; index < 2; index++)
        {
            ushort id = checked((ushort)(firstId + index));
            var request = new DnsDatagram(id, false, DnsOpcode.StandardQuery, false, false,
                true, false, false, false, DnsResponseCode.NoError, [question],
                udpPayloadSize: limit,
                options: EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(
                    clientSource, 0, clientAddress));
            byte[] queryBytes = Wire(request);
            await client.SendAsync(queryBytes, timeout.Token);
            var clientTask = client.ReceiveAsync(timeout.Token).AsTask();
            var peers = new List<object>();
            while (!clientTask.IsCompleted)
            {
                var first = await Task.WhenAny(clientTask, pendingPeer);
                if (first == clientTask)
                    break;
                var forwarded = await pendingPeer;
                if (++peerRequests > 8)
                    throw new InvalidDataException("Unbounded ECS REFUSED peer retries");
                var peerQuery = Read(forwarded.Buffer);
                if (peerQuery.IsResponse || peerQuery.Question.Count != 1 ||
                    !peerQuery.Question.Single().Equals(question))
                    throw new InvalidDataException("ECS REFUSED forwarded question differs");
                bool refused = peerRequests == 1;
                var reply = new DnsDatagram(peerQuery.Identifier, true, DnsOpcode.StandardQuery,
                    false, false, peerQuery.RecursionDesired, true, false, false,
                    refused ? DnsResponseCode.Refused : DnsResponseCode.NoError,
                    peerQuery.Question,
                    refused ? null : [new DnsResourceRecord(name, DnsResourceRecordType.A,
                        DnsClass.IN, ttl, new DnsARecordData(answerAddress))],
                    udpPayloadSize: limit);
                byte[] replyBytes = Wire(reply);
                await peer.SendAsync(replyBytes, forwarded.RemoteEndPoint, timeout.Token);
                peers.Add(new {
                    query_hex = Convert.ToHexStringLower(forwarded.Buffer),
                    response_hex = Convert.ToHexStringLower(replyBytes),
                    requester = forwarded.RemoteEndPoint.ToString(),
                    refused,
                });
                pendingPeer = peer.ReceiveAsync(timeout.Token).AsTask();
            }
            var response = await clientTask;
            var parsed = Read(response.Buffer);
            if (!response.RemoteEndPoint.Equals(endpoint) || !parsed.IsResponse ||
                parsed.Identifier != id || parsed.Question.Count != 1 ||
                !parsed.Question.Single().Equals(question))
                throw new InvalidDataException("Uncorrelated ECS REFUSED client reply");
            rows.Add(new {
                id, query_hex = Convert.ToHexStringLower(queryBytes),
                response_hex = Convert.ToHexStringLower(response.Buffer),
                peer_requests = peers.Count, peers,
            });
        }
        var quiet = Task.Delay(observationMs, timeout.Token);
        if (pendingPeer.IsCompleted || await Task.WhenAny(pendingPeer, quiet) != quiet)
            throw new InvalidDataException("ECS REFUSED peer request arrived after lookup");
        await server.StopAsync();
        if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly => assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
            throw new InvalidOperationException("Excluded advisory dependency loaded");
        Console.WriteLine(JsonSerializer.Serialize(new {
            @case = spec.GetProperty("case").GetString(), rows, peer_requests = peerRequests,
        }));
    }

    private static byte[] Wire(DnsDatagram packet)
    {
        using var output = new MemoryStream();
        packet.WriteTo(output);
        return output.ToArray();
    }

    private static DnsDatagram Read(byte[] data)
    {
        using var input = new MemoryStream(data);
        var packet = DnsDatagram.ReadFrom(input);
        if (input.Position != input.Length)
            throw new InvalidDataException("Unconsumed ECS REFUSED packet bytes");
        return packet;
    }
}
