using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using DnsServerCore;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static class ResolverEcsCap
{
    public static async Task CaptureAsync(JsonElement spec, string config, object assemblies)
    {
        string name = spec.GetProperty("name").GetString()!;
        var clientAddress = IPAddress.Parse(spec.GetProperty("client_address").GetString()!);
        bool ipv6 = clientAddress.AddressFamily == AddressFamily.InterNetworkV6;
        var answerAddress = IPAddress.Parse(spec.GetProperty("answer").GetString()!);
        byte clientSource = spec.GetProperty("client_source").GetByte();
        byte maximum = spec.GetProperty("max_source").GetByte();
        ushort limit = spec.GetProperty("udp_limit").GetUInt16();
        ushort firstId = spec.GetProperty("first_id").GetUInt16();
        uint ttl = spec.GetProperty("ttl").GetUInt32();
        int observationMs = spec.GetProperty("observation_ms").GetInt32();
        var question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
        var endpoint = new IPEndPoint(IPAddress.Loopback, 54058);
        var peerEndpoint = new IPEndPoint(IPAddress.Parse("127.0.0.11"), 53011);
        using var peer = new UdpClient(peerEndpoint);
        using var control = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var client = new UdpClient(new IPEndPoint(IPAddress.Parse("127.0.0.31"), 0));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        control.Connect(peerEndpoint);
        client.Connect(endpoint);

        await using var log = new LogManager(true, config);
        await using var server = new DnsServer(config, config, endpoint, log, "fixture.example");
        server.Recursion = DnsServerRecursion.Allow;
        server.EnableBlocking = server.EnableCachePrefetch = server.ServeStale = server.DnssecValidation = false;
        server.EDnsClientSubnet = true;
        if (ipv6)
            server.EDnsClientSubnetIPv6PrefixLength = maximum;
        else
            server.EDnsClientSubnetIPv4PrefixLength = maximum;
        server.ForwarderRetries = 1;
        server.ForwarderTimeout = server.ClientTimeout = 1000;
        server.UdpPayloadSize = limit;
        server.Forwarders = [new NameServerAddress(peerEndpoint)];
        await server.StartAsync(true);

        byte[] marker = [0x73, 0x35, 0x63];
        await control.SendAsync(marker, timeout.Token);
        var observed = await peer.ReceiveAsync(timeout.Token);
        if (!observed.Buffer.AsSpan().SequenceEqual(marker) ||
            !observed.RemoteEndPoint.Equals(control.Client.LocalEndPoint))
            throw new InvalidDataException("ECS cap peer observer control failed");

        Console.WriteLine(JsonSerializer.Serialize(new {
            process = Environment.ProcessId, runtime = Environment.Version.ToString(),
            culture = System.Globalization.CultureInfo.CurrentCulture.Name, assemblies,
            path = "DnsServer UDP/Forwarder", case_id = spec.GetProperty("case").GetString(),
            peer_observer_control = true,
            max_source = ipv6 ? server.EDnsClientSubnetIPv6PrefixLength : server.EDnsClientSubnetIPv4PrefixLength,
            forwarder_peer = peerEndpoint.ToString(), observation_ms = observationMs,
        }));

        var firstQuery = Request(firstId);
        byte[] firstQueryBytes = Wire(firstQuery);
        await client.SendAsync(firstQueryBytes, timeout.Token);
        var firstPeer = await peer.ReceiveAsync(timeout.Token);
        var firstPeerQuery = Read(firstPeer.Buffer);
        if (firstPeerQuery.IsResponse || firstPeerQuery.Question.Count != 1 ||
            !firstPeerQuery.Question.Single().Equals(question))
            throw new InvalidDataException("ECS cap forwarded question differs");
        byte[] firstPeerReply = PeerReply(firstPeerQuery);
        await peer.SendAsync(firstPeerReply, firstPeer.RemoteEndPoint, timeout.Token);
        var cold = await client.ReceiveAsync(timeout.Token);
        ValidateClient(cold, firstId);

        var cached = server.CacheZoneManager.Query(firstQuery);
        var cachedAnswer = cached?.Answer.SingleOrDefault(record => record.Type == DnsResourceRecordType.A);
        var secondQuery = Request(checked((ushort)(firstId + 1)));
        byte[] secondQueryBytes = Wire(secondQuery);
        var pendingPeer = peer.ReceiveAsync(timeout.Token).AsTask();
        await client.SendAsync(secondQueryBytes, timeout.Token);
        var warmTask = client.ReceiveAsync(timeout.Token).AsTask();
        var peerRows = new List<object> { PeerRow(firstPeer, firstPeerReply) };
        if (await Task.WhenAny(warmTask, pendingPeer) == pendingPeer)
        {
            var secondPeer = await pendingPeer;
            var secondPeerQuery = Read(secondPeer.Buffer);
            if (secondPeerQuery.IsResponse || secondPeerQuery.Question.Count != 1 ||
                !secondPeerQuery.Question.Single().Equals(question))
                throw new InvalidDataException("ECS cap warm forwarder question differs");
            byte[] secondPeerReply = PeerReply(secondPeerQuery);
            await peer.SendAsync(secondPeerReply, secondPeer.RemoteEndPoint, timeout.Token);
            peerRows.Add(PeerRow(secondPeer, secondPeerReply));
            pendingPeer = peer.ReceiveAsync(timeout.Token).AsTask();
        }
        var warm = await warmTask;
        ValidateClient(warm, checked((ushort)(firstId + 1)));
        var quiet = Task.Delay(observationMs, timeout.Token);
        if (pendingPeer.IsCompleted || await Task.WhenAny(pendingPeer, quiet) != quiet)
            throw new InvalidDataException("ECS cap peer request arrived after the warm reply");
        await server.StopAsync();
        if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly => assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
            throw new InvalidOperationException("Excluded advisory dependency loaded");

        Console.WriteLine(JsonSerializer.Serialize(new {
            @case = spec.GetProperty("case").GetString(),
            cold = Exchange(firstQueryBytes, cold.Buffer),
            warm = Exchange(secondQueryBytes, warm.Buffer),
            cache = new { address = (cachedAnswer?.RDATA as DnsARecordData)?.Address.ToString(),
                ttl = cachedAnswer?.TTL, source = cached?.GetEDnsClientSubnetOption()?.SourcePrefixLength,
                scope = cached?.GetEDnsClientSubnetOption()?.ScopePrefixLength },
            peer_requests = peerRows.Count, peers = peerRows,
        }));

        DnsDatagram Request(ushort id) => new(id, false, DnsOpcode.StandardQuery,
            false, false, true, false, false, false, DnsResponseCode.NoError, [question],
            udpPayloadSize: limit,
            options: EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(clientSource, 0, clientAddress));

        byte[] PeerReply(DnsDatagram query)
        {
            var subnet = query.GetEDnsClientSubnetOption();
            if (subnet is null && clientSource != 0)
                throw new InvalidDataException("ECS cap peer query omitted ECS");
            var answer = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN,
                ttl, new DnsARecordData(answerAddress));
            var reply = new DnsDatagram(query.Identifier, true, DnsOpcode.StandardQuery,
                false, false, query.RecursionDesired, true, false, false,
                DnsResponseCode.NoError, query.Question, [answer], udpPayloadSize: limit,
                options: subnet is null ? null : EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(
                    subnet.SourcePrefixLength, spec.GetProperty("peer_scope").GetByte(), subnet.Address));
            return Wire(reply);
        }

        void ValidateClient(UdpReceiveResult packet, ushort id)
        {
            var response = Read(packet.Buffer);
            if (!packet.RemoteEndPoint.Equals(endpoint) || !response.IsResponse ||
                response.Identifier != id || response.Question.Count != 1 ||
                !response.Question.Single().Equals(question))
                throw new InvalidDataException("Uncorrelated ECS cap client reply");
        }

        object PeerRow(UdpReceiveResult packet, byte[] response) => new {
            query_hex = Convert.ToHexStringLower(packet.Buffer),
            response_hex = Convert.ToHexStringLower(response),
            requester = packet.RemoteEndPoint.ToString(),
        };

        object Exchange(byte[] query, byte[] response) => new {
            query_hex = Convert.ToHexStringLower(query), response_hex = Convert.ToHexStringLower(response),
        };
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
            throw new InvalidDataException("Unconsumed ECS cap packet bytes");
        return packet;
    }
}
