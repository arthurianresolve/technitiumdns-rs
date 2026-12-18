using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using DnsServerCore;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static class ResolverStaleCnameScope
{
    public static async Task CaptureAsync(JsonElement spec, string config, object assemblies)
    {
        string name = spec.GetProperty("name").GetString()!;
        uint ttl = spec.GetProperty("ttl").GetUInt32();
        ushort limit = spec.GetProperty("udp_limit").GetUInt16();
        ushort firstId = spec.GetProperty("first_id").GetUInt16();
        int observationMs = spec.GetProperty("observation_ms").GetInt32();
        int waitBeforeLookupMs = spec.TryGetProperty("wait_before_lookup_ms", out var waitSpec)
            ? waitSpec.GetInt32() : 0;
        bool staleRefresh = spec.TryGetProperty("stale_refresh", out var staleSpec) && staleSpec.GetBoolean();
        var steps = spec.GetProperty("steps").EnumerateArray().ToArray();
        bool ipv6 = IPAddress.Parse(steps[0].GetProperty("address").GetString()!).AddressFamily == AddressFamily.InterNetworkV6;
        bool ipv6Socket = steps[0].TryGetProperty("client_bind", out var firstBind) &&
            IPAddress.Parse(firstBind.GetString()!).AddressFamily == AddressFamily.InterNetworkV6;
        string target = spec.GetProperty("target").GetString()!;
        var question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
        var endpoint = new IPEndPoint(ipv6Socket ? IPAddress.IPv6Loopback : IPAddress.Loopback, 54058);
        var peerEndpoint = new IPEndPoint(IPAddress.Parse("127.0.0.11"), 53011);
        using var peer = new UdpClient(peerEndpoint);
        using var control = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var client = new UdpClient(new IPEndPoint(
            ipv6Socket ? IPAddress.IPv6Loopback : IPAddress.Parse("127.0.0.31"), 0));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        control.Connect(peerEndpoint);
        client.Connect(endpoint);

        await using var log = new LogManager(true, config);
        await using var server = new DnsServer(config, config, endpoint, log, "fixture.example");
        server.Recursion = DnsServerRecursion.Allow;
        server.EnableBlocking = server.EnableCachePrefetch = server.DnssecValidation = false;
        server.ServeStale = staleRefresh;
        server.EDnsClientSubnet = true;
        if (ipv6)
            server.EDnsClientSubnetIPv6PrefixLength = spec.GetProperty("max_source").GetByte();
        else
            server.EDnsClientSubnetIPv4PrefixLength = spec.GetProperty("max_source").GetByte();
        if (waitBeforeLookupMs > 0 || staleRefresh)
            server.CacheZoneManager.MinimumRecordTtl = 0;
        if (staleRefresh)
        {
            server.ServeStaleMaxWaitTime = spec.GetProperty("refresh_wait_ms").GetInt32();
            server.CacheZoneManager.ServeStaleTtl = spec.GetProperty("stale_window").GetUInt32();
            server.CacheZoneManager.ServeStaleAnswerTtl = spec.GetProperty("stale_answer_ttl").GetUInt32();
            server.CacheZoneManager.ServeStaleResetTtl = spec.GetProperty("expiry_reset_ttl").GetUInt32();
        }
        server.ForwarderRetries = 1;
        server.ForwarderTimeout = staleRefresh ? spec.GetProperty("forwarder_timeout_ms").GetInt32() : 1000;
        server.ClientTimeout = staleRefresh ? spec.GetProperty("client_timeout_ms").GetInt32() : 1000;
        server.UdpPayloadSize = limit;
        server.Forwarders = [new NameServerAddress(peerEndpoint)];
        await server.StartAsync(true);

        byte[] marker = [0x73, 0x35, 0x6f];
        await control.SendAsync(marker, timeout.Token);
        var observed = await peer.ReceiveAsync(timeout.Token);
        if (!observed.Buffer.AsSpan().SequenceEqual(marker) ||
            !observed.RemoteEndPoint.Equals(control.Client.LocalEndPoint))
            throw new InvalidDataException("ECS overlap peer observer control failed");

        Console.WriteLine(JsonSerializer.Serialize(new {
            process = Environment.ProcessId, runtime = Environment.Version.ToString(),
            culture = System.Globalization.CultureInfo.CurrentCulture.Name, assemblies,
            path = "DnsServer UDP/Forwarder", case_id = spec.GetProperty("case").GetString(),
            peer_observer_control = true,
            max_source = ipv6 ? server.EDnsClientSubnetIPv6PrefixLength : server.EDnsClientSubnetIPv4PrefixLength,
            forwarder_peer = peerEndpoint.ToString(), observation_ms = observationMs,
        }));

        var pendingPeer = peer.ReceiveAsync(timeout.Token).AsTask();
        var rows = new List<object>();
        object[]? retained = null;
        bool concurrentPriming = spec.TryGetProperty("concurrent_priming", out var concurrentSpec) && concurrentSpec.GetBoolean();
        if (concurrentPriming)
        {
            if (steps.Length != 3)
                throw new InvalidDataException("Concurrent ECS overlap needs three steps");
            var primingQueries = new byte[2][];
            var primingPeers = new UdpReceiveResult[2];
            for (int index = 0; index < 2; index++)
            {
                primingQueries[index] = Wire(Request(steps[index], checked((ushort)(firstId + index))));
                await client.SendAsync(primingQueries[index], timeout.Token);
            }
            var seen = new bool[2];
            for (int received = 0; received < 2; received++)
            {
                var forwarded = await pendingPeer;
                var forwardedQuery = Read(forwarded.Buffer);
                var subnet = forwardedQuery.GetEDnsClientSubnetOption() ??
                    throw new InvalidDataException("Concurrent ECS peer query omitted ECS");
                int index = Array.FindIndex(steps[..2], step =>
                    step.GetProperty("address").GetString() == subnet.Address.ToString() &&
                    step.GetProperty("source").GetByte() == subnet.SourcePrefixLength);
                if (index < 0 || seen[index])
                    throw new InvalidDataException("Concurrent ECS peer requests were not distinct");
                seen[index] = true;
                primingPeers[index] = forwarded;
                pendingPeer = peer.ReceiveAsync(timeout.Token).AsTask();
            }
            for (int index = 0; index < 2; index++)
            {
                object peerRow = await RespondToPeer(primingPeers[index], steps[index]);
                byte[] response = await ReceiveClient(checked((ushort)(firstId + index)));
                rows.Add(new {
                    id = steps[index].GetProperty("id").GetString(),
                    query_hex = Convert.ToHexStringLower(primingQueries[index]),
                    response_hex = Convert.ToHexStringLower(response),
                    peer_requests = 1, peer = peerRow,
                });
            }
        }
        for (int index = concurrentPriming ? 2 : 0; index < steps.Length; index++)
        {
            if (steps[index].TryGetProperty("wait_before_ms", out var waitBeforeStep))
                await Task.Delay(waitBeforeStep.GetInt32(), timeout.Token);
            if (index == 2 || (steps.Length == 2 && index == 1))
            {
                if (waitBeforeLookupMs > 0)
                    await Task.Delay(waitBeforeLookupMs, timeout.Token);
                var records = new List<DnsResourceRecord>();
                server.CacheZoneManager.ListAllRecords(name, records);
                retained = records.Where(record => record.Type is DnsResourceRecordType.A or DnsResourceRecordType.CNAME)
                    .Select(record => new {
                        scope = record.Tag?.GetType().GetProperty("EDnsClientSubnet")?.GetValue(record.Tag)?.ToString(),
                        type = (int)record.Type, data = record.RDATA.ToString(),
                        ttl = record.TTL, expired = record.IsExpired(false),
                    }).OrderBy(record => record.scope, StringComparer.Ordinal)
                    .Cast<object>().ToArray();
            }
            var step = steps[index];
            ushort id = checked((ushort)(firstId + index));
            byte[] queryBytes = Wire(Request(step, id));
            using var boundClient = step.TryGetProperty("client_bind", out var bindSpec)
                ? new UdpClient(new IPEndPoint(IPAddress.Parse(bindSpec.GetString()!), 0))
                : null;
            var queryClient = boundClient ?? client;
            boundClient?.Connect(endpoint);
            await queryClient.SendAsync(queryBytes, timeout.Token);
            var clientTask = queryClient.ReceiveAsync(timeout.Token).AsTask();
            var first = await Task.WhenAny(clientTask, pendingPeer);
            bool requirePeer = step.TryGetProperty("require_peer", out var requirement)
                ? requirement.GetBoolean() : index < 2;
            if (requirePeer && first != pendingPeer)
                throw new InvalidDataException("ECS overlap priming request missed controlled peer");
            object? peerRow = null;
            int peerRequestCount = 0;
            bool? clientBeforePeerReply = null;
            if (first == pendingPeer)
            {
                var forwarded = await pendingPeer;
                if (step.TryGetProperty("peer_delay_ms", out var peerDelay))
                {
                    await Task.Delay(peerDelay.GetInt32(), timeout.Token);
                    clientBeforePeerReply = false;
                }
                peerRow = await RespondToPeer(forwarded, step,
                    clientBeforePeerReply is null ? null : () => clientBeforePeerReply = clientTask.IsCompleted);
                peerRequestCount++;
                pendingPeer = peer.ReceiveAsync(timeout.Token).AsTask();
                if (step.TryGetProperty("peer_kind", out var peerKind) && peerKind.GetString() == "cname")
                {
                    object? targetPeer = null;
                    if (await Task.WhenAny(pendingPeer, Task.Delay(2000, timeout.Token)) == pendingPeer)
                    {
                        targetPeer = await RespondToTarget(await pendingPeer, step);
                        peerRequestCount++;
                        pendingPeer = peer.ReceiveAsync(timeout.Token).AsTask();
                    }
                    peerRow = new { alias = peerRow, target = targetPeer };
                }
            }
            else if (step.TryGetProperty("peer_delay_ms", out var heldDelay))
            {
                clientBeforePeerReply = true;
                if (await Task.WhenAny(pendingPeer, Task.Delay(heldDelay.GetInt32(), timeout.Token)) == pendingPeer)
                {
                    peerRow = await RespondToPeer(await pendingPeer, step);
                    peerRequestCount++;
                    pendingPeer = peer.ReceiveAsync(timeout.Token).AsTask();
                }
            }
            byte[] response = await ReceiveClient(id, clientTask);
            if (staleRefresh)
            {
                var records = new List<DnsResourceRecord>();
                server.CacheZoneManager.ListAllRecords(name, records);
                var retainedAfter = records.Where(record => record.Type is DnsResourceRecordType.A or DnsResourceRecordType.CNAME)
                    .Select(record => new {
                        scope = record.Tag?.GetType().GetProperty("EDnsClientSubnet")?.GetValue(record.Tag)?.ToString(),
                        type = (int)record.Type, data = record.RDATA.ToString(),
                        ttl = record.TTL, original_ttl = record.OriginalTtlValue,
                        stale = record.IsStale, expired = record.IsExpired(false),
                    }).OrderBy(record => record.scope, StringComparer.Ordinal).ToArray();
                if (clientBeforePeerReply is not null)
                    rows.Add(new {
                        id = step.GetProperty("id").GetString(),
                        query_hex = Convert.ToHexStringLower(queryBytes),
                        response_hex = Convert.ToHexStringLower(response),
                        peer_requests = peerRequestCount, peer = peerRow,
                        client_before_peer_reply = clientBeforePeerReply.Value,
                        client_source = queryClient.Client.LocalEndPoint!.ToString(),
                        retained_after = retainedAfter,
                    });
                else
                    rows.Add(new {
                        id = step.GetProperty("id").GetString(),
                        query_hex = Convert.ToHexStringLower(queryBytes),
                        response_hex = Convert.ToHexStringLower(response),
                        peer_requests = peerRequestCount, peer = peerRow,
                        retained_after = retainedAfter,
                    });
            }
            else if (boundClient is not null)
                rows.Add(new {
                    id = step.GetProperty("id").GetString(),
                    query_hex = Convert.ToHexStringLower(queryBytes),
                    response_hex = Convert.ToHexStringLower(response),
                    client_source = queryClient.Client.LocalEndPoint!.ToString(),
                    peer_requests = peerRequestCount, peer = peerRow,
                });
            else
                rows.Add(new {
                    id = step.GetProperty("id").GetString(),
                    query_hex = Convert.ToHexStringLower(queryBytes),
                    response_hex = Convert.ToHexStringLower(response),
                    peer_requests = peerRequestCount, peer = peerRow,
                });
        }
        var quiet = Task.Delay(observationMs, timeout.Token);
        if (pendingPeer.IsCompleted || await Task.WhenAny(pendingPeer, quiet) != quiet)
            throw new InvalidDataException("ECS overlap peer request arrived after lookup");
        await server.StopAsync();
        if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly => assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
            throw new InvalidOperationException("Excluded advisory dependency loaded");

        if (concurrentPriming)
            Console.WriteLine(JsonSerializer.Serialize(new {
                @case = spec.GetProperty("case").GetString(), rows, retained,
                concurrent_priming = true, late_peer_request = false,
            }));
        else if (waitBeforeLookupMs > 0)
            Console.WriteLine(JsonSerializer.Serialize(new {
                @case = spec.GetProperty("case").GetString(), rows, retained,
                wait_before_lookup_ms = waitBeforeLookupMs, late_peer_request = false,
            }));
        else
            Console.WriteLine(JsonSerializer.Serialize(new {
                @case = spec.GetProperty("case").GetString(), rows, retained,
                late_peer_request = false,
            }));

        DnsDatagram Request(JsonElement step, ushort id) => new(id, false,
            DnsOpcode.StandardQuery, false, false, true, false, false, false,
            DnsResponseCode.NoError, [question], udpPayloadSize: limit,
            options: EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(
                step.GetProperty("source").GetByte(), 0,
                IPAddress.Parse(step.GetProperty("address").GetString()!)));

        async Task<object> RespondToPeer(UdpReceiveResult forwarded, JsonElement step, Action? beforeSend = null)
        {
            var peerQuery = Read(forwarded.Buffer);
            if (peerQuery.IsResponse || peerQuery.Question.Count != 1 ||
                !peerQuery.Question.Single().Equals(question))
                throw new InvalidDataException("ECS overlap forwarded question differs");
            var subnet = peerQuery.GetEDnsClientSubnetOption() ??
                throw new InvalidDataException("ECS overlap peer query omitted ECS");
            uint peerTtl = step.TryGetProperty("peer_ttl", out var peerTtlSpec)
                ? peerTtlSpec.GetUInt32() : ttl;
            bool cname = step.TryGetProperty("peer_kind", out var peerKind) && peerKind.GetString() == "cname";
            DnsResourceRecord[] answers = cname
                ? [new DnsResourceRecord(name, DnsResourceRecordType.CNAME, DnsClass.IN, peerTtl,
                    new DnsCNAMERecordData(target))]
                : [new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, peerTtl,
                    new DnsARecordData(IPAddress.Parse(step.GetProperty("peer_answer").GetString()!)))];
            var reply = new DnsDatagram(peerQuery.Identifier, true, DnsOpcode.StandardQuery,
                false, false, peerQuery.RecursionDesired, true, false, false,
                DnsResponseCode.NoError, peerQuery.Question,
                answers,
                udpPayloadSize: limit,
                options: EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(
                    subnet.SourcePrefixLength, step.GetProperty("peer_scope").GetByte(), subnet.Address));
            byte[] replyBytes = Wire(reply);
            beforeSend?.Invoke();
            await peer.SendAsync(replyBytes, forwarded.RemoteEndPoint, timeout.Token);
            return new {
                query_hex = Convert.ToHexStringLower(forwarded.Buffer),
                response_hex = Convert.ToHexStringLower(replyBytes),
                requester = forwarded.RemoteEndPoint.ToString(),
            };
        }

        async Task<object> RespondToTarget(UdpReceiveResult forwarded, JsonElement step)
        {
            var peerQuery = Read(forwarded.Buffer);
            if (peerQuery.IsResponse || peerQuery.Question.Count != 1 ||
                peerQuery.Question.Single().Name.TrimEnd('.') != target ||
                peerQuery.Question.Single().Type != DnsResourceRecordType.A)
                throw new InvalidDataException("Changed CNAME target peer question differs");
            var subnet = peerQuery.GetEDnsClientSubnetOption();
            var reply = new DnsDatagram(peerQuery.Identifier, true, DnsOpcode.StandardQuery,
                false, false, peerQuery.RecursionDesired, true, false, false,
                DnsResponseCode.NoError, peerQuery.Question,
                [new DnsResourceRecord(target, DnsResourceRecordType.A, DnsClass.IN,
                    step.GetProperty("peer_ttl").GetUInt32(),
                    new DnsARecordData(IPAddress.Parse(spec.GetProperty("target_address").GetString()!)))],
                udpPayloadSize: limit,
                options: subnet is null ? null : EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(
                    subnet.SourcePrefixLength, step.GetProperty("peer_scope").GetByte(), subnet.Address));
            byte[] replyBytes = Wire(reply);
            await peer.SendAsync(replyBytes, forwarded.RemoteEndPoint, timeout.Token);
            return new {
                query_hex = Convert.ToHexStringLower(forwarded.Buffer),
                response_hex = Convert.ToHexStringLower(replyBytes),
                requester = forwarded.RemoteEndPoint.ToString(),
            };
        }

        async Task<byte[]> ReceiveClient(ushort id, Task<UdpReceiveResult>? pending = null)
        {
            var response = await (pending ?? client.ReceiveAsync(timeout.Token).AsTask());
            var parsed = Read(response.Buffer);
            if (!response.RemoteEndPoint.Equals(endpoint) || !parsed.IsResponse ||
                parsed.Identifier != id || parsed.Question.Count != 1 ||
                !parsed.Question.Single().Equals(question))
                throw new InvalidDataException("Uncorrelated ECS overlap client reply");
            return response.Buffer;
        }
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
            throw new InvalidDataException("Unconsumed ECS overlap packet bytes");
        return packet;
    }
}
