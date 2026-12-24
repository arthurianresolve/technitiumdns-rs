"""Frozen inputs and narrow development overlays for the forwarding-index comparison."""

import hashlib
import json
from pathlib import Path
import subprocess

from compare_policy_lists import require

ROOT = Path(__file__).resolve().parents[2]
INPUT = 'evidence/s05/forwarding-index-current/inputs.json'
POLICY = 'crates/tdns-policy/src/forwarding.rs'
ORIGINAL = 'tools/reference/NativeRoutes/Program.cs'
PROBE = 'tools/reference/forwarding_selector_probe.rs'
PRIOR = '17e82a97^'
CLIENTS = ('127.0.0.1', '127.0.0.2')
PEERS = ('first', 'second', 'third', 'private', 'fallback')
QUIET_MS = 100
FIRST = 44000
FIXTURES = tuple(f'evidence/s04/forwarding{suffix}' for suffix in
                 ('', '-single-label', '-route-decisions', '-multi-pattern'))


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inputs():
    return json.loads((ROOT / INPUT).read_bytes())


def replace_once(text, before, after):
    require(text.count(before) == 1, 'forwarding-index overlay anchor changed')
    return text.replace(before, after)


def rust_function(text, signature):
    start = text.index(signature)
    first = text.index('{', start)
    depth = 1
    end = first + 1
    while depth:
        depth += (text[end] == '{') - (text[end] == '}')
        end += 1
    return text[start:end]


def scanner_identity(text):
    prior = subprocess.check_output(['git', 'show', f'{PRIOR}:{POLICY}'], cwd=ROOT, text=True)
    signatures = ('fn select_rule<', 'fn match_domain(', 'fn matched_domain(')
    identity = {}
    for signature in signatures:
        before, now = (rust_function(source, signature) for source in (prior, text))
        require(before == now, 'prior linear scanner implementation changed')
        identity[signature] = hashlib.sha256(now.encode()).hexdigest()
    return identity


def linear_source(text):
    scanner_identity(text)
    return replace_once(text,
        'let (rule, targets) = self.indexes[index]\n            .select(&group.rules, labels)',
        'let (rule, targets) =\n            select_rule(group.rules.iter().map(|rule| (rule, &rule.targets)), labels)')


def observer_source(text):
    before = '''        Some(ForwardRoute {
            network,
            group: &group.name,
            rule,
            targets,
        })'''
    after = '''        let route = ForwardRoute {
            network,
            group: &group.name,
            rule,
            targets,
        };
        let name = labels.iter().map(|label| String::from_utf8_lossy(label)).collect::<Vec<_>>().join(".");
        let targets = route.targets.iter().map(|target| format!(
            "{{\\"protocol\\":\\"{:?}\\",\\"forwarder\\":{:?},\\"validation\\":{}}}",
            target.transport, target.endpoint, target.validate_dnssec)).collect::<Vec<_>>().join(",");
        eprintln!("synthetic-forwarding-index {{\\"client\\":\\"{}\\",\\"name\\":{:?},\\"network\\":\\"{}\\",\\"group\\":{:?},\\"rule\\":{:?},\\"routes\\":[{}]}}",
                  client, name, route.network, route.group, route.rule, targets);
        Some(route)'''
    return replace_once(text, before, after)


def selector_wrapper(data, fixture='index-current'):
    return [dict(fixture=fixture, snapshot=name, queries=data['queries'], document=dict(
        enableForwarding=True, networkGroupMap=data['networkGroupMap'], forwarders=data['forwarders'],
        groups=[dict(name='primary', forwardings=rules), dict(name='narrow', forwardings=data['narrowRules'])]))
        for name, rules in data['snapshots'].items()]


def original_source(text):
    text = replace_once(text, 'args.Length != 4', 'args.Length is not (4 or 5)')
    text = replace_once(text, 'using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(50));',
        'using var indexInputs = args.Length == 5 ? JsonDocument.Parse(File.ReadAllText(args[4])) : null;\n'
        'using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(240));')
    text = replace_once(text,
        'string[] peers = ["catchall", "wildcard", "exact", "default", "native", "alternate", "fallback"];',
        'string[] peers = indexInputs is null\n'
        '    ? ["catchall", "wildcard", "exact", "default", "native", "alternate", "fallback"]\n'
        '    : ["first", "second", "third", "private", "fallback"];')
    text = replace_once(text,
        'var groups = new Dictionary<string, string> { ["127.0.0.0/8"] = "primary", ["127.0.0.2/32"] = "second" };',
        'var groups = indexInputs is null\n'
        '    ? new Dictionary<string, string> { ["127.0.0.0/8"] = "primary", ["127.0.0.2/32"] = "second" }\n'
        '    : indexInputs.RootElement.GetProperty("networkGroupMap").EnumerateObject()\n'
        '        .ToDictionary(item => item.Name, item => item.Value.GetString()!);')
    start = text.index('var rules = new[] { Rule(')
    end = text.index('await server.StopAsync();', start)
    original = text[start:end]
    extended = '''else
{
    var config = indexInputs.RootElement;
    foreach (var snapshot in config.GetProperty("snapshots").EnumerateObject())
    {
        var document = JsonSerializer.Serialize(new {
            networkGroupMap = groups,
            forwarders = config.GetProperty("forwarders").EnumerateArray().Select(peer => new {
                name = peer.GetProperty("name").GetString()!, forwarderProtocol = "Udp",
                forwarderAddresses = new[] { addresses[peer.GetProperty("name").GetString()!] }, dnssecValidation = false,
            }).ToArray(),
            groups = new[] {
                new { name = "primary", forwardings = snapshot.Value },
                new { name = "narrow", forwardings = config.GetProperty("narrowRules") },
            },
        });
        await application.InitializeAsync(internalServer, document);
        server.CacheZoneManager.Flush();
        foreach (var input in config.GetProperty("queries").EnumerateArray())
        {
            var client = clients.Single(client => ((IPEndPoint)client.Client.LocalEndPoint!).Address.ToString()
                == input.GetProperty("client").GetString());
            foreach (var phase in new[] { "cold", "warm" })
                await Query(snapshot.Name, "control", client, input.GetProperty("name").GetString()!, phase);
        }
    }
}
'''
    text = text[:start] + 'if (indexInputs is null)\n{\n' + original + '}\n' + extended + text[end:]
    text = replace_once(text, 'false, false, true, true, false, false, DnsResponseCode.NoError, dns.Question, [Address(name, 2)]));',
        'false, false, true, true, false, false, DnsResponseCode.NoError, dns.Question,\n'
        '                [Address(name, indexInputs is null ? 2 : 10 + index - clients.Length)]));')
    text = replace_once(text, '            var subnet = route.Request.GetEDnsClientSubnetOption();',
        '            if (route.Response is null) continue;\n'
        '            var subnet = route.Request.GetEDnsClientSubnetOption();')
    text = replace_once(text,
        'peer = peers[index - clients.Length], query_hex = Convert.ToHexStringLower(packet.Buffer),',
        'peer = peers[index - clients.Length], source = packet.RemoteEndPoint.ToString(),\n'
        '                destination = all[index].Client.LocalEndPoint!.ToString(),\n'
        '                query_hex = Convert.ToHexStringLower(packet.Buffer),')
    return text


def cases():
    yield 'setup', dict(id='setup', name='probe.example.com', client=CLIENTS[0]), 'cold'
    for snapshot in inputs()['snapshots']:
        for query in inputs()['queries']:
            for phase in ('cold', 'warm'):
                yield snapshot, query, phase
