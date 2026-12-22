using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Quic;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using DnsServerCore;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static class ResolverEcsUnsolicitedQuic
{
    private sealed record PeerRow(string query_hex, string response_hex, string requester, bool scoped);

    public static async Task CaptureAsync(JsonElement spec, string config, object assemblies,
        Func<DnsServer, Task>? installRoutes = null)
    {
        if (!OperatingSystem.IsLinux() || !QuicListener.IsSupported || !QuicConnection.IsSupported)
            throw new PlatformNotSupportedException("Pinned DoQ capture requires QUIC support");
        string name = spec.GetProperty("name").GetString()!;
        ushort firstId = spec.GetProperty("first_id").GetUInt16();
        ushort limit = spec.GetProperty("udp_limit").GetUInt16();
        uint ttl = spec.GetProperty("ttl").GetUInt32();
        int observationMs = spec.GetProperty("observation_ms").GetInt32();
        var ecsAddress = IPAddress.Parse(spec.GetProperty("ecs_address").GetString()!);
        byte ecsSource = spec.GetProperty("ecs_source").GetByte();
        byte ecsScope = spec.GetProperty("ecs_scope").GetByte();
        var scopedAnswer = IPAddress.Parse(spec.GetProperty("scoped_answer").GetString()!);
        var plainAnswer = IPAddress.Parse(spec.GetProperty("plain_answer").GetString()!);
        var question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
        bool reuse = spec.TryGetProperty("second_name", out var other);
        var secondQuestion = reuse ? new DnsQuestionRecord(other.GetString()!, DnsResourceRecordType.A, DnsClass.IN) : question;
        var routeSteps = spec.TryGetProperty("steps", out var steps)
            ? steps.EnumerateArray().Select(step => (
                Client: step.GetProperty("client").GetInt32(),
                Question: new DnsQuestionRecord(step.GetProperty("name").GetString()!, DnsResourceRecordType.A, DnsClass.IN))).ToArray()
            : null;
        var endpoint = new IPEndPoint(IPAddress.Loopback, 54058);
        var peerEndpoint = new IPEndPoint(IPAddress.Parse("127.0.0.11"), 53011);
        using var certificate = X509CertificateLoader.LoadPkcs12FromFile(
            Path.Combine(config, "server.pfx"), "disposable");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        using var stopPeer = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
        var alpn = new SslApplicationProtocol("doq");
        await using var listener = await QuicListener.ListenAsync(new QuicListenerOptions {
            ListenEndPoint = peerEndpoint,
            ListenBacklog = 16,
            ApplicationProtocols = [alpn],
            ConnectionOptionsCallback = (_, _, _) => ValueTask.FromResult(new QuicServerConnectionOptions {
                DefaultCloseErrorCode = 0,
                DefaultStreamErrorCode = 1,
                MaxInboundUnidirectionalStreams = 0,
                MaxInboundBidirectionalStreams = 16,
                IdleTimeout = TimeSpan.FromSeconds(4),
                ServerAuthenticationOptions = new SslServerAuthenticationOptions {
                    ServerCertificate = certificate,
                    ApplicationProtocols = [alpn],
                },
            }),
        }, timeout.Token);

        await using var control = await QuicConnection.ConnectAsync(new QuicClientConnectionOptions {
            RemoteEndPoint = peerEndpoint,
            DefaultCloseErrorCode = 0,
            DefaultStreamErrorCode = 1,
            ClientAuthenticationOptions = new SslClientAuthenticationOptions {
                TargetHost = "localhost", ApplicationProtocols = [alpn],
            },
        }, timeout.Token);
        await using (var observed = await listener.AcceptConnectionAsync(timeout.Token))
        {
            if (!observed.RemoteEndPoint.Equals(control.LocalEndPoint) ||
                observed.NegotiatedApplicationProtocol != alpn ||
                observed.TargetHostName != "localhost")
                throw new InvalidDataException("DoQ unsolicited ECS peer observer control failed");
        }
        await control.CloseAsync(0, timeout.Token);

        var peers = new ConcurrentQueue<PeerRow>();
        var errors = new ConcurrentQueue<Exception>();
        var handlers = new List<Task>();
        int peerRequests = 0;
        int quicConnections = 0;
        var acceptTask = AcceptAsync();
        using var firstClient = new UdpClient(new IPEndPoint(IPAddress.Parse("127.0.0.31"), 0));
        using var secondClient = new UdpClient(new IPEndPoint(IPAddress.Parse("127.0.0.32"), 0));
        firstClient.Connect(endpoint);
        secondClient.Connect(endpoint);
        await using var log = new LogManager(true, config);
        await using var server = new DnsServer(config, config, endpoint, log, "fixture.example");
        server.Recursion = DnsServerRecursion.Allow;
        server.EnableBlocking = server.EnableCachePrefetch = server.ServeStale = server.DnssecValidation = false;
        server.EDnsClientSubnet = false;
        server.ForwarderRetries = 1;
        server.ForwarderTimeout = server.ClientTimeout = 1000;
        server.UdpPayloadSize = limit;
        if (installRoutes is null)
            server.Forwarders = [new NameServerAddress("localhost", peerEndpoint, DnsTransportProtocol.Quic)];
        await server.StartAsync(true);
        if (installRoutes is not null)
            await installRoutes(server);

        Console.WriteLine(JsonSerializer.Serialize(new {
            process = Environment.ProcessId, runtime = Environment.Version.ToString(),
            culture = CultureInfo.CurrentCulture.Name, assemblies,
            path = installRoutes is null ? "DnsServer UDP/DoQ Forwarder" : "Advanced Forwarding UDP/DoQ", case_id = spec.GetProperty("case").GetString(),
            peer_observer_control = true, ecs_enabled = server.EDnsClientSubnet,
            forwarder_peer = peerEndpoint.ToString(), observation_ms = observationMs,
        }));
        var rows = new List<object>();
        UdpClient[] clients = routeSteps is not null
            ? routeSteps.Select(step => step.Client == 0 ? firstClient : secondClient).ToArray()
            : reuse ? [firstClient, firstClient, firstClient] : [firstClient, secondClient];
        for (int index = 0; index < clients.Length; index++)
        {
            var requested = routeSteps is null ? (reuse && index == 1 ? secondQuestion : question) : routeSteps[index].Question;
            ushort id = checked((ushort)(firstId + index));
            var request = new DnsDatagram(id, false, DnsOpcode.StandardQuery, false, false,
                true, false, false, false, DnsResponseCode.NoError, [requested],
                udpPayloadSize: limit);
            byte[] queryBytes = Wire(request);
            await clients[index].SendAsync(queryBytes, timeout.Token);
            var response = await clients[index].ReceiveAsync(timeout.Token);
            var parsed = Read(response.Buffer);
            if (!response.RemoteEndPoint.Equals(endpoint) || !parsed.IsResponse ||
                parsed.Identifier != id || parsed.Question.Count != 1 ||
                !parsed.Question.Single().Equals(requested))
                throw new InvalidDataException("Uncorrelated DoQ unsolicited ECS client reply");
            var rowPeers = new List<PeerRow>();
            while (peers.TryDequeue(out var peer))
                rowPeers.Add(peer);
            rows.Add(new {
                id, client = clients[index].Client.LocalEndPoint!.ToString(),
                query_hex = Convert.ToHexStringLower(queryBytes),
                response_hex = Convert.ToHexStringLower(response.Buffer),
                peer_requests = rowPeers.Count, peers = rowPeers,
            });
        }
        await Task.Delay(observationMs, timeout.Token);
        if (!peers.IsEmpty)
            throw new InvalidDataException("DoQ unsolicited ECS peer request arrived after lookup");
        var cacheQuery = new DnsDatagram(0, false, DnsOpcode.StandardQuery, false,
            false, true, false, false, false, DnsResponseCode.NoError,
            [question], udpPayloadSize: limit);
        var cached = server.CacheZoneManager.Query(cacheQuery);
        var cachedAnswer = cached?.Answer.SingleOrDefault(record => record.Type == DnsResourceRecordType.A);
        var cachedEcs = cached?.GetEDnsClientSubnetOption();
        await server.StopAsync();
        stopPeer.Cancel();
        await acceptTask;
        await Task.WhenAll(handlers);
        if (errors.TryDequeue(out var error))
            throw new InvalidDataException("DoQ unsolicited ECS peer failed", error);
        if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly =>
            assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
            throw new InvalidOperationException("Excluded advisory dependency loaded");
        Console.WriteLine(JsonSerializer.Serialize(new {
            @case = spec.GetProperty("case").GetString(), rows, peer_requests = peerRequests,
            cache_lookup = new {
                address = (cachedAnswer?.RDATA as DnsARecordData)?.Address.ToString(),
                ttl = cachedAnswer?.TTL,
                ecs_source = cachedEcs?.SourcePrefixLength,
                ecs_scope = cachedEcs?.ScopePrefixLength,
            },
            quic_connections = quicConnections, alpn = alpn.ToString(),
        }));

        async Task AcceptAsync()
        {
            try
            {
                while (!stopPeer.IsCancellationRequested)
                {
                    var connection = await listener.AcceptConnectionAsync(stopPeer.Token);
                    Interlocked.Increment(ref quicConnections);
                    handlers.Add(HandleAsync(connection));
                }
            }
            catch (OperationCanceledException) when (stopPeer.IsCancellationRequested) { }
            catch (ObjectDisposedException) when (stopPeer.IsCancellationRequested) { }
        }

        async Task HandleAsync(QuicConnection connection)
        {
            await using (connection)
            {
                try
                {
                    if (connection.NegotiatedApplicationProtocol != alpn ||
                        connection.TargetHostName != "localhost")
                        throw new InvalidDataException("DoQ peer ALPN or name differs");
                    do
                    {
                        await using var stream = await connection.AcceptInboundStreamAsync(stopPeer.Token);
                        byte[] header = new byte[2];
                        await stream.ReadExactlyAsync(header, stopPeer.Token);
                        int size = BinaryPrimitives.ReadUInt16BigEndian(header);
                        if (size == 0)
                            throw new InvalidDataException("Empty DoQ unsolicited ECS peer query");
                        byte[] data = new byte[size];
                        await stream.ReadExactlyAsync(data, stopPeer.Token);
                        if (await stream.ReadAsync(new byte[1], stopPeer.Token) != 0)
                            throw new InvalidDataException("Extra DoQ unsolicited ECS query bytes");
                        var peerQuery = Read(data);
                        if (peerQuery.IsResponse || peerQuery.Question.Count != 1 ||
                            !(peerQuery.Question.Single().Equals(question) || peerQuery.Question.Single().Equals(secondQuestion)
                                  || (routeSteps?.Any(step => step.Question.Equals(peerQuery.Question[0])) ?? false)))
                            throw new InvalidDataException("DoQ unsolicited ECS forwarded question differs");
                        bool scoped = Interlocked.Increment(ref peerRequests) == 1 && !reuse;
                        if (peerRequests > 8)
                            throw new InvalidDataException("Unbounded DoQ unsolicited ECS peer retries");
                        var reply = new DnsDatagram(peerQuery.Identifier, true, DnsOpcode.StandardQuery,
                            false, false, peerQuery.RecursionDesired, true, false, false,
                            DnsResponseCode.NoError, peerQuery.Question,
                            [new DnsResourceRecord(peerQuery.Question[0].Name, DnsResourceRecordType.A, DnsClass.IN, ttl,
                                new DnsARecordData(scoped ? scopedAnswer : plainAnswer))],
                            udpPayloadSize: limit,
                            options: scoped ? EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(
                                ecsSource, ecsScope, ecsAddress) : null);
                        byte[] answer = Wire(reply);
                        byte[] frame = new byte[answer.Length + 2];
                        BinaryPrimitives.WriteUInt16BigEndian(frame, checked((ushort)answer.Length));
                        answer.CopyTo(frame, 2);
                        peers.Enqueue(new PeerRow(Convert.ToHexStringLower(data),
                            Convert.ToHexStringLower(answer), connection.RemoteEndPoint.ToString(), scoped));
                        await stream.WriteAsync(frame, stopPeer.Token);
                        stream.CompleteWrites();
                    } while (reuse && !stopPeer.IsCancellationRequested);
                }
                catch (OperationCanceledException) when (stopPeer.IsCancellationRequested) { }
                catch (QuicException error) when (stopPeer.IsCancellationRequested ||
                    (reuse && error.QuicError == QuicError.ConnectionAborted && error.ApplicationErrorCode == 0)) { }
                catch (Exception error) { errors.Enqueue(error); }
            }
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
            throw new InvalidDataException("Unconsumed DoQ unsolicited ECS packet bytes");
        return packet;
    }
}
