using System.Net;
using System.Net.Sockets;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;

internal sealed record ValidationExchange(byte[] Sent, byte[] Received, DnsDatagram Reply)
{
    public static async Task<ValidationExchange> QueryAsync(UdpClient client, IPEndPoint endpoint,
        DnsDatagram request, CancellationToken token)
    {
        using var wire = new MemoryStream();
        request.WriteTo(wire);
        var sent = wire.ToArray();
        await client.SendAsync(sent, token);
        var response = await client.ReceiveAsync(token);
        using var data = new MemoryStream(response.Buffer);
        var reply = DnsDatagram.ReadFrom(data);
        if (!response.RemoteEndPoint.Equals(endpoint) || reply.Identifier != request.Identifier ||
            !reply.IsResponse || !reply.Question.Single().Equals(request.Question.Single()) || data.Position != data.Length)
            throw new InvalidDataException("Uncorrelated DNS reply");
        return new ValidationExchange(sent, response.Buffer, reply);
    }

    public object Observe(string phase, int peerQueries) => new {
        id = Reply.Identifier, phase,
        query_hex = Convert.ToHexStringLower(Sent), response_hex = Convert.ToHexStringLower(Received),
        rcode = (int)Reply.RCODE, ad = Reply.AuthenticData, cd = Reply.CheckingDisabled,
        answers = Reply.Answer.Select(record => (int)record.Type),
        ede = Reply.EDNS?.Options.Select(option => option.Data).OfType<EDnsExtendedDnsErrorOptionData>()
            .Select(error => new { code = (int)error.InfoCode, text = error.ExtraText ?? "" }),
        peer_queries = peerQueries,
    };

    public object ObserveNegative(string phase, int peerQueries) => new {
        id = Reply.Identifier, phase,
        query_hex = Convert.ToHexStringLower(Sent), response_hex = Convert.ToHexStringLower(Received),
        rcode = (int)Reply.RCODE, ad = Reply.AuthenticData, cd = Reply.CheckingDisabled,
        answers = Reply.Answer.Select(record => (int)record.Type),
        authority = Reply.Authority.Select(record => new {
            name = record.Name, type = (int)record.Type, ttl = record.TTL,
        }),
        ede = Reply.EDNS?.Options.Select(option => option.Data).OfType<EDnsExtendedDnsErrorOptionData>()
            .Select(error => new { code = (int)error.InfoCode, text = error.ExtraText ?? "" }),
        peer_queries = peerQueries,
    };
}
