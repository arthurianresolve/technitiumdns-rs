using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using TechnitiumLibrary.Net;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ClientConnection;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("en-US");
if (args.Length != 2 || args[1] is not ("rotate" or "restart"))
    throw new ArgumentException("Expected a build manifest and rotate or restart");
if (Environment.GetEnvironmentVariable("TDNS_EGRESS_NS") is not string network ||
    new FileInfo("/proc/self/ns/net").LinkTarget != network)
    throw new InvalidOperationException("Run the reference via the isolated egress harness");
using var manifest = JsonDocument.Parse(File.ReadAllText(args[0]));
var expectedDigest = manifest.RootElement.GetProperty("assemblies").EnumerateArray()
    .Single(a => a.GetProperty("name").GetString() == "TechnitiumLibrary.Net")
    .GetProperty("sha256").GetString();
var assembly = typeof(DnsClientConnection).Assembly;
var loadedDigest = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(assembly.Location)));
if (expectedDigest != loadedDigest)
    throw new InvalidDataException("egress reference assembly digest differs");

Console.WriteLine(JsonSerializer.Serialize(new
{
    runtime = RuntimeInformation.FrameworkDescription,
    architecture = RuntimeInformation.ProcessArchitecture.ToString(),
    process = Environment.ProcessId,
    phase = args[1],
    identity = assembly.FullName,
    sha256 = loadedDigest
}));

UdpClientConnection.CreateSocketPool(enableIPv6: true);
try
{
    foreach (var lab in new[]
    {
        new Lab(1000, "192.0.2.200", "192.0.2.10", "192.0.2.11"),
        new Lab(2000, "2001:db8:31::200", "2001:db8:31::10", "2001:db8:31::11")
    })
        await lab.RunAsync(args[1] == "restart");
}
finally
{
    UdpClientConnection.DisposeSocketPool();
}

sealed class Lab(int Base, string Upstream, string A, string B)
{
    private readonly IPAddress upstream = IPAddress.Parse(Upstream);
    private readonly IPAddress a = IPAddress.Parse(A);
    private readonly IPAddress b = IPAddress.Parse(B);

    private DnsClientConnection Client(DnsTransportProtocol protocol)
    {
        var endpoint = new IPEndPoint(upstream, protocol == DnsTransportProtocol.Tls ? 54042 : 54040);
        return protocol switch
        {
            DnsTransportProtocol.Udp => new UdpClientConnection(new NameServerAddress(endpoint, protocol), null),
            DnsTransportProtocol.Tcp => new TcpClientConnection(new NameServerAddress(endpoint, protocol), null),
            DnsTransportProtocol.Tls => new TlsClientConnection(new NameServerAddress("egress.example", endpoint, protocol), null),
            _ => throw new ArgumentException("Unexpected lab protocol")
        };
    }

    private void SetSource(IPAddress? selected)
    {
        bool ipv4 = upstream.AddressFamily == AddressFamily.InterNetwork;
        NetworkAddress[]? networks = selected is null ? null : [new NetworkAddress(selected, ipv4 ? (byte)32 : (byte)128)];
        if (ipv4)
            DnsClientConnection.IPv4SourceAddresses = networks;
        else
            DnsClientConnection.IPv6SourceAddresses = networks;
    }

    private void SetAddress(bool active)
    {
        var command = new ProcessStartInfo("ip") { UseShellExecute = false };
        var cidr = $"{b}/{(b.AddressFamily == AddressFamily.InterNetwork ? 24 : 64)}";
        foreach (var word in new[] { "address", active ? "add" : "del", cidr, "dev", "tdns-node" })
            command.ArgumentList.Add(word);
        if (active && b.AddressFamily == AddressFamily.InterNetworkV6)
            command.ArgumentList.Add("nodad");
        using var ip = Process.Start(command) ?? throw new InvalidOperationException("Failed to start iproute2");
        if (!ip.WaitForExit(2000) || ip.ExitCode != 0)
            throw new InvalidOperationException("Failed to update the isolated test source");
    }

    private static async Task QueryAsync(DnsClientConnection client, int identifier)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        string name = identifier.ToString(CultureInfo.InvariantCulture) + ".example";
        var request = new DnsDatagram((ushort)identifier, false, DnsOpcode.StandardQuery,
            false, false, true, false, false, false, DnsResponseCode.NoError,
            [new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN)]);
        var reply = await client.QueryAsync(request, timeout: 2000, retries: 1, timeout.Token);
        if (reply.Identifier != identifier || reply.RCODE != DnsResponseCode.NoError ||
            reply.Question.Count != 1 || reply.Question[0].Name != name)
            throw new InvalidDataException($"DNS reply differs for question {name}");
    }

    private async Task ExchangeAsync(int first)
    {
        await using var udp = Client(DnsTransportProtocol.Udp);
        await using var tcp = Client(DnsTransportProtocol.Tcp);
        await using var dot = Client(DnsTransportProtocol.Tls);
        await QueryAsync(udp, first);
        await QueryAsync(tcp, first + 1);
        await QueryAsync(dot, first + 2);
    }

    private async Task RequireMissingAddressAsync(DnsTransportProtocol protocol, int query)
    {
        await using var client = Client(protocol);
        try
        {
            await QueryAsync(client, query);
        }
        catch (SocketException error) when (error.SocketErrorCode == SocketError.AddressNotAvailable)
        {
            Console.WriteLine(JsonSerializer.Serialize(new { query, protocol = protocol.ToString(), socket_error = error.SocketErrorCode.ToString() }));
            return;
        }
        throw new InvalidDataException($"Expected an unavailable explicit source for {protocol}");
    }

    internal async Task RunAsync(bool restart)
    {
        using var listener = new UdpClient(new IPEndPoint(a, 54041));
        using var caller = new UdpClient(new IPEndPoint(a, 0));
        caller.Connect((IPEndPoint)listener.Client.LocalEndPoint!);
        var fixedPeer = (IPEndPoint)caller.Client.LocalEndPoint!;
        async Task VerifyIngressAsync()
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            byte[] marker = [(byte)(Base >> 8), (byte)(Base & 255)];
            await caller.SendAsync(marker, timeout.Token);
            var ingress = await listener.ReceiveAsync(timeout.Token);
            if (!ingress.RemoteEndPoint.Equals(fixedPeer) || !ingress.Buffer.SequenceEqual(marker))
                throw new InvalidDataException("Fixed inbound socket did not receive the expected request");
            await listener.SendAsync(ingress.Buffer, ingress.RemoteEndPoint, timeout.Token);
            var reply = await caller.ReceiveAsync(timeout.Token);
            if (!reply.RemoteEndPoint.Equals(listener.Client.LocalEndPoint) || !reply.Buffer.SequenceEqual(marker))
                throw new InvalidDataException("Fixed inbound socket did not return the expected response");
        }

        await VerifyIngressAsync();
        if (restart)
        {
            SetSource(b);
            await ExchangeAsync(Base + 15);
            await VerifyIngressAsync();
            return;
        }

        SetSource(a);
        await using var originalTcp = Client(DnsTransportProtocol.Tcp);
        await using var originalUdp = Client(DnsTransportProtocol.Udp);
        await using var originalDot = Client(DnsTransportProtocol.Tls);
        await QueryAsync(originalTcp, Base + 1);
        await QueryAsync(originalUdp, Base + 2);
        await QueryAsync(originalDot, Base + 3);

        SetSource(b);
        await QueryAsync(originalTcp, Base + 4);
        await QueryAsync(originalDot, Base + 5);
        await ExchangeAsync(Base + 6);
        await VerifyIngressAsync();

        // These observations probe fresh sockets after removal. Close the earlier
        // UDP pool so a socket bound before address removal cannot supply the trial.
        UdpClientConnection.DisposeSocketPool();
        SetAddress(false);
        try
        {
            await RequireMissingAddressAsync(DnsTransportProtocol.Udp, Base + 18);
            await RequireMissingAddressAsync(DnsTransportProtocol.Tcp, Base + 19);
            await RequireMissingAddressAsync(DnsTransportProtocol.Tls, Base + 20);
            SetSource(null);
            await ExchangeAsync(Base + 9);
            await VerifyIngressAsync();
        }
        finally
        {
            SetAddress(true);
        }

        SetSource(b);
        UdpClientConnection.CreateSocketPool(enableIPv6: true);
        await ExchangeAsync(Base + 12);
        await VerifyIngressAsync();
    }
}
