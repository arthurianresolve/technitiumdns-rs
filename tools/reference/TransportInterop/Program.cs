using System.Buffers.Binary;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Quic;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.Loader;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text.Json;
using DnsServerCore;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

[assembly: SupportedOSPlatform("linux")]

if (args.Length != 4 || args[0] is not ("reference" or "candidate"))
    throw new ArgumentException("Expected role, run directory, outer namespace and S00 manifest");
AssemblyLoadContext.Default.Resolving += (_, name) => name.Name == "Microsoft.Bcl.Cryptography"
    ? throw new FileNotFoundException("Excluded advisory dependency from encrypted DNS probe")
    : null;
if (new FileInfo("/proc/self/ns/net").LinkTarget == args[2])
    throw new InvalidOperationException("Run the original only in a new network namespace");
if (!QuicConnection.IsSupported || (args[0] == "reference" && !QuicListener.IsSupported))
    throw new PlatformNotSupportedException("The reference test requires working MsQuic");
using var reviewed = JsonDocument.Parse(File.ReadAllText(args[3]));
var digests = reviewed.RootElement.GetProperty("build_sha256");
VerifyReference(typeof(DnsDatagram).Assembly, digests);
Console.WriteLine(JsonSerializer.Serialize(new {
    runtime = Environment.Version.ToString(), process = Environment.ProcessId,
    quic_listener = QuicListener.IsSupported, quic_connection = QuicConnection.IsSupported
}));

const int dot = 54151, doh2 = 54152, doh3 = 54153, doq = 54154, proxyUdp = 54155, proxyTcp = 54156;
if (args[0] == "reference")
{
    int https = doh2;
    await using var log = new LogManager(true, args[1]);
    await using var server = new DnsServer(args[1], args[1], new IPEndPoint(IPAddress.Loopback, 54150), log, "fixture.example");
    VerifyReference(typeof(DnsServer).Assembly, digests);
    server.DnssecValidation = false;
    server.Recursion = DnsServerRecursion.Deny;
    server.EnableDnsOverTls = true;
    server.EnableDnsOverHttps = true;
    server.EnableDnsOverHttp3 = true;
    server.EnableDnsOverQuic = true;
    server.EnableDnsOverUdpProxy = true;
    server.EnableDnsOverTcpProxy = true;
    server.DnsOverUdpProxyPort = proxyUdp;
    server.DnsOverTcpProxyPort = proxyTcp;
    server.DnsReverseProxyNetworkACL = [
        new NetworkAccessControl(IPAddress.Parse("127.0.0.2"), 32, deny: true),
        new NetworkAccessControl(IPAddress.Parse("127.0.0.0"), 24),
    ];
    server.DnsOverTlsPort = dot;
    server.DnsOverHttpsPort = https;
    server.DnsOverQuicPort = doq;
    server.SetDnsTlsCertificate(Path.Combine(args[1], "server.pfx"), "disposable", true);
    await server.StartAsync(true);
    await ObserveAsync(dot, https, https, doq);
    await ObserveProxyAsync(proxyUdp, proxyTcp, legacyUdp: true);
    await server.StopAsync();
}
else
{
    await ObserveAsync(dot, doh2, doh3, doq);
    await ObserveProxyAsync(proxyUdp, proxyTcp, legacyUdp: false);
}
if (AppDomain.CurrentDomain.GetAssemblies().Any(a => a.GetName().Name == "Microsoft.Bcl.Cryptography"))
    throw new InvalidOperationException("Advisory dependency loaded");

static void VerifyReference(System.Reflection.Assembly assembly, JsonElement digests)
{
    var name = assembly.GetName().Name!;
    var digest = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(assembly.Location)));
    if (digests.GetProperty(name).GetString() != digest)
        throw new InvalidDataException($"Reference assembly has the wrong digest: {name}");
    Console.WriteLine(JsonSerializer.Serialize(new { assembly = assembly.FullName, digest }));
}

static async Task ObserveAsync(int dot, int doh2, int doh3, int doq)
{
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
    var ct = timeout.Token;
    using (var socket = new TcpClient())
    {
        await socket.ConnectAsync(IPAddress.Loopback, dot, ct);
        await using var stream = new SslStream(socket.GetStream());
        await stream.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = "localhost" }, ct);
        foreach (ushort id in new ushort[] { 405, 406 })
        {
            await WriteFrameAsync(stream, Query(id), ct);
            Observe("dot", "tcp", id, await ReadFrameAsync(stream, ct), stream.NegotiatedApplicationProtocol.ToString());
        }
    }

    using (var http = new HttpClient())
    {
        foreach (var (version, port, first) in new[] { (HttpVersion.Version20, doh2, 407), (HttpVersion.Version30, doh3, 409) })
        foreach (bool get in new[] { true, false })
        {
            ushort id = (ushort)(first + (get ? 0 : 1));
            byte[] query = Query(id);
            string base64 = Convert.ToBase64String(query).TrimEnd('=').Replace('+', '-').Replace('/', '_');
            string url = $"https://127.0.0.1:{port}/dns-query" + (get ? $"?dns={base64}" : "");
            using var request = new HttpRequestMessage(get ? HttpMethod.Get : HttpMethod.Post, url)
            { Version = version, VersionPolicy = HttpVersionPolicy.RequestVersionExact };
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/dns-message"));
            if (!get)
            {
                request.Content = new ByteArrayContent(query);
                request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/dns-message");
            }
            using var response = await http.SendAsync(request, ct);
            response.EnsureSuccessStatusCode();
            if (response.Version != version || response.Content.Headers.ContentType?.MediaType != "application/dns-message")
                throw new InvalidDataException("wrong DoH HTTP response version or media type");
            Observe($"doh{version.Major}", request.Method.Method, id, await response.Content.ReadAsByteArrayAsync(ct),
                version.ToString(), response.Headers.CacheControl?.ToString());
        }
    }

    await using var connection = await QuicConnection.ConnectAsync(new QuicClientConnectionOptions {
        RemoteEndPoint = new IPEndPoint(IPAddress.Loopback, doq),
        DefaultStreamErrorCode = 3,
        DefaultCloseErrorCode = 0,
        ClientAuthenticationOptions = new SslClientAuthenticationOptions {
            TargetHost = "localhost", ApplicationProtocols = [new SslApplicationProtocol("doq")]
        }
    }, ct);
    for (int count = 0; count < 2; count++)
    {
        await using var stream = await connection.OpenOutboundStreamAsync(QuicStreamType.Bidirectional, ct);
        await WriteFrameAsync(stream, Query(0), ct);
        stream.CompleteWrites();
        Observe("doq", $"stream-{count}", 0, await ReadFrameAsync(stream, ct), connection.NegotiatedApplicationProtocol.ToString());
        if (await stream.ReadAsync(new byte[1], ct) != 0)
            throw new InvalidDataException("extra data after DoQ response");
    }
}

static async Task ObserveProxyAsync(int udpPort, int tcpPort, bool legacyUdp)
{
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
    var ct = timeout.Token;
    var udpEndpoint = new IPEndPoint(IPAddress.Loopback, udpPort);
    var tcpEndpoint = new IPEndPoint(IPAddress.Loopback, tcpPort);
    var trusted = new IPEndPoint(IPAddress.Loopback, 0);
    var untrusted = new IPEndPoint(IPAddress.Parse("127.0.0.2"), 0);

    using var udp = new UdpClient(trusted);
    udp.Connect(udpEndpoint);
    await SendProxyDatagramAsync(udp, ProxyHeader(0x12), 501, ct);
    await SendProxyDatagramAsync(udp, ProxyHeader(0x00, local: true), 502, ct);
    using var blockedUdp = new UdpClient(untrusted);
    blockedUdp.Connect(udpEndpoint);
    await RequireUdpSilenceAsync(blockedUdp, ProxyHeader(0x12), 503, "untrusted");
    if (legacyUdp)
        await SendProxyDatagramAsync(udp, ProxyV1(), 504, ct);
    else
        await RequireUdpSilenceAsync(udp, ProxyV1(), 504, "v1");

    foreach (var (header, id) in new (byte[], ushort)[] { (ProxyV1(), 505), (ProxyHeader(0x11), 506) })
    {
        using var tcp = new TcpClient(trusted);
        await tcp.ConnectAsync(tcpEndpoint, ct);
        var stream = tcp.GetStream();
        await stream.WriteAsync(header, ct);
        await WriteFrameAsync(stream, Query(id), ct);
        ProxyReply("proxy-tcp", id, await ReadFrameAsync(stream, ct));
    }
    using var blockedTcp = new TcpClient(untrusted);
    await blockedTcp.ConnectAsync(tcpEndpoint, ct);
    var invalid = blockedTcp.GetStream();
    try
    {
        await invalid.WriteAsync(ProxyHeader(0x11), ct);
        await WriteFrameAsync(invalid, Query(507), ct);
        if (await invalid.ReadAsync(new byte[1], ct) != 0)
            throw new InvalidDataException("Untrusted TCP proxy received a response");
    }
    catch (IOException error) when (error.InnerException is SocketException socket &&
        socket.SocketErrorCode is SocketError.ConnectionReset or SocketError.Shutdown or SocketError.ConnectionAborted)
    {
        // Reset means the socket closed without delivering application bytes.
    }
    Console.WriteLine(JsonSerializer.Serialize(new { proxy = "proxy-tcp", id = 507, outcome = "untrusted" }));

    using var onNetwork = new UdpClient(new IPEndPoint(IPAddress.Parse("127.0.0.3"), 0));
    onNetwork.Connect(udpEndpoint);
    await SendProxyDatagramAsync(onNetwork, ProxyHeader(0x12), 508, ct);
}

static byte[] ProxyV1() => "PROXY TCP4 192.0.2.20 192.0.2.40 1234 53\r\n"u8.ToArray();

static byte[] ProxyHeader(byte transport, bool local = false)
{
    byte[] signature = [13, 10, 13, 10, 0, 13, 10, 81, 85, 73, 84, 10];
    return local
        ? [.. signature, 0x20, 0, 0, 0]
        : [.. signature, 0x21, transport, 0, 12, 192, 0, 2, 20, 192, 0, 2, 40, 4, 210, 0, 53];
}

static async Task SendProxyDatagramAsync(UdpClient client, byte[] header, ushort id, CancellationToken token)
{
    byte[] query = [.. header, .. Query(id)];
    await client.SendAsync(query, token);
    var reply = await client.ReceiveAsync(token);
    if (!reply.RemoteEndPoint.Equals(client.Client.RemoteEndPoint))
        throw new InvalidDataException("Proxy datagram reply came from the wrong listener");
    ProxyReply("proxy-udp", id, reply.Buffer);
}

static async Task RequireUdpSilenceAsync(UdpClient client, byte[] header, ushort id, string outcome)
{
    using var window = new CancellationTokenSource(TimeSpan.FromMilliseconds(300));
    byte[] query = [.. header, .. Query(id)];
    await client.SendAsync(query, window.Token);
    try
    {
        _ = await client.ReceiveAsync(window.Token);
        throw new InvalidDataException($"UDP proxy trial {id} received an unexpected reply");
    }
    catch (OperationCanceledException) when (window.IsCancellationRequested)
    {
        Console.WriteLine(JsonSerializer.Serialize(new { proxy = "proxy-udp", id, outcome, window_ms = 300 }));
    }
}

static void ProxyReply(string transport, ushort id, byte[] payload)
{
    CheckDnsResponse(id, payload);
    Console.WriteLine(JsonSerializer.Serialize(new { proxy = transport, id, outcome = "reply", payload = Convert.ToHexStringLower(payload) }));
}

static void Observe(string transport, string operation, ushort id, byte[] payload, string negotiated, string? cache = null)
{
    CheckDnsResponse(id, payload);
    Console.WriteLine(JsonSerializer.Serialize(new { transport, operation, id, negotiated, cache, payload = Convert.ToHexStringLower(payload) }));
}

static void CheckDnsResponse(ushort id, byte[] payload)
{
    using var packet = new MemoryStream(payload);
    var answer = DnsDatagram.ReadFrom(packet);
    if (answer.Identifier != id || answer.RCODE != DnsResponseCode.Refused || answer.Answer.Count != 0 || answer.Question[0].Name != "peer.example")
        throw new InvalidDataException($"unexpected DNS response for query {id}");
}

static byte[] Query(ushort id)
{
    var message = new DnsDatagram(id, false, DnsOpcode.StandardQuery, false, false, true, false,
        false, false, DnsResponseCode.NoError, [new DnsQuestionRecord("peer.example", DnsResourceRecordType.A, DnsClass.IN)]);
    using var stream = new MemoryStream();
    message.WriteTo(stream);
    return stream.ToArray();
}

static async Task<byte[]> ReadFrameAsync(Stream stream, CancellationToken ct)
{
    byte[] prefix = new byte[2];
    await stream.ReadExactlyAsync(prefix, ct);
    byte[] payload = new byte[BinaryPrimitives.ReadUInt16BigEndian(prefix)];
    await stream.ReadExactlyAsync(payload, ct);
    return payload;
}

static async Task WriteFrameAsync(Stream stream, byte[] payload, CancellationToken ct)
{
    byte[] prefix = new byte[2];
    BinaryPrimitives.WriteUInt16BigEndian(prefix, (ushort)payload.Length);
    await stream.WriteAsync(prefix, ct);
    await stream.WriteAsync(payload, ct);
}
