"""Frozen independent-caller schedules and development-only observation overlays."""

import hashlib
import json
from pathlib import Path

from compare_policy_lists import require
import original_waiter_lifecycle as original

ROOT = Path(__file__).resolve().parents[2]
INPUT = 'evidence/s05/waiter-deadlines/inputs.json'
RUST_PROBE = 'tools/reference/waiter_deadline_observer.rs'
CS_BODY = 'tools/reference/waiter_deadline_body.cs'
CS_CLIENTS = 'tools/reference/waiter_deadline_clients.cs'
POOL = 'crates/tdns-resolver/src/pool.rs'
NATIVE = 'crates/tdns-resolver/src/native.rs'


def spec():
    data = json.loads((ROOT / INPUT).read_bytes())
    for parent in data['parents'].values():
        require(hashlib.sha256((ROOT / parent['path']).read_bytes()).hexdigest() == parent['sha256'],
                'deadline independent parent changed')
    return data


def original_source(text):
    text = original.runner_source(text)
    before = '    peer_observer_control = true,'
    require(text.count(before) == 1, 'deadline original settings anchor changed')
    text = text.replace(before, '    deadline_mode = spec.GetProperty("mode").GetString(),\n    client_timeout_ms = server.ClientTimeout, forwarder_timeout_ms = server.ForwarderTimeout,\n' + before)
    start = text.index('var question = new DnsQuestionRecord(')
    end = text.index('int tasksAfter = PendingWorkers();', start)
    question, common = text[start:end].split('\n', 1)
    edits = (
        ('var queries = new List<string>();', ''),
        ('var peerRequest =', 'peerRequest ='), ('var held = new {', 'held = new {'),
        ('byte[] responseWire =', 'responseWire ='), ('var replies = await', 'replies = await'),
        ('byte[] warmQuery =', 'warmQuery ='), ('var warmReply = await', 'warmReply = await'),
        ('int latePeerDatagrams = 0;', 'latePeerDatagrams = 0;'),
    )
    for before, after in edits:
        require(common.count(before) == 1, 'deadline original common schedule anchor changed')
        common = common.replace(before, after)
    prefix = '''
var queries = new List<string>();
UdpReceiveResult peerRequest;
byte[] responseWire, warmQuery;
object held, warmReply;
object[] replies;
int latePeerDatagrams = 0;
if (spec.GetProperty("mode").GetString() == "common")
{
'''
    combined = question + prefix + common + '\n}\nelse\n{\n' + (ROOT / CS_BODY).read_text() + '\n}\n'
    return text[:start] + combined + text[end:]


def request_lookup_source(text):
    """Carry the peer through the request and accounting wrappers, including cache misses."""
    client = 'observer_client: Option<std::net::IpAddr>,'
    prefix = '\n        &self,\n        key: Key,\n        address: Option<std::net::IpAddr>,\n'
    request = '    pub async fn lookup_with_request(' + prefix + (
        '        ingress_deadline: Instant,\n        request: &Datagram,\n        server_limit: u16,\n')
    inner = prefix + '        request: Option<&Datagram>,\n        server_limit: u16,\n        ingress_deadline: Instant,\n'
    calls = (
        ('self.lookup_inner(key, address, None, 1232, ingress_deadline)', 'None'),
        ('self.lookup_inner(key, address, Some(request), server_limit, ingress_deadline)', 'observer_client'),
        ('.lookup_native_inner(key, address, request, server_limit, ingress_deadline)', 'observer_client'),
    )
    for call, peer in calls:
        require(text.count(call) == 1, 'deadline native lookup wrapper changed')
        text = text.replace(call, call[:-1] + ', ' + peer + ')')
    require(text.count(request) == 1, 'deadline native lookup signature changed')
    text = text.replace(request, request.replace('        request:', '        ' + client + '\n        request:'))
    for start in ('    async fn lookup_inner(' + inner, '    async fn lookup_native_inner(' + inner):
        signature = start + '    ) -> Result<Hit, Failure>'
        require(text.count(signature) == 1, 'deadline native lookup signature changed')
        text = text.replace(signature, start + '        ' + client + '\n    ) -> Result<Hit, Failure>')
    return text


def address_lookup_source(text):
    """Reconstruct the archived address-only overlays byte for byte."""
    signature = '        ingress_deadline: Instant,\n    ) -> Result<Hit, Failure>'
    observed = signature.replace('    ) ->', '        observer_client: Option<std::net::IpAddr>,\n    ) ->')
    methods = ['    pub async fn lookup_with_address(']
    if 'async fn lookup_inner(' in text:
        methods.append('    async fn lookup_inner(')
        call = 'self.lookup_inner(key, address, ingress_deadline).await'
        require(text.count(call) == 1, 'deadline native lookup wrapper changed')
        text = text.replace(call, 'self.lookup_inner(key, address, ingress_deadline, observer_client).await')
    for method in methods:
        prefix = method + '\n        &self,\n        key: Key,\n        address: Option<std::net::IpAddr>,\n'
        require(text.count(prefix + signature) == 1, 'deadline native lookup signature changed')
        text = text.replace(prefix + signature, prefix + observed)
    call = 'self.lookup_with_address(key, None, ingress_deadline).await'
    require(text.count(call) == 1, 'deadline native pool anchor changed')
    return text.replace(call, 'self.lookup_with_address(key, None, ingress_deadline, None).await')


def pool_source(text):
    bindings = (
        ('let (mut receiver, _permit, stale) = {', 'let (receiver, permit, stale) = {'),
        ('let (mut receiver, _permit, _client_waiter, stale) = {',
         'let (receiver, permit, _client_waiter, stale) = {'),
    )
    matches = [pair for pair in bindings if text.count(pair[0]) == 1]
    require(len(matches) == 1, 'deadline native waiter binding anchor changed')
    binding, = matches
    if 'async fn lookup_with_request(' in text:
        text = request_lookup_source(text)
    else:
        text = address_lookup_source(text)
    edits = (
        ('struct Flight {\n', 'struct Flight {\n    deadline_sender: watch::Sender<Option<Result<Arc<Answer>, Failure>>>,\n'),
        ('        let mut owner = Owner {', '        let deadline_sender = sender.clone();\n        let mut owner = Owner {'),
        ('            Flight {\n', '            Flight {\n                deadline_sender,\n'),
        binding,
        ('        let until = if stale {',
         '        let mut receiver = DeadlineWaiter::new(self, key.clone(), observer_client, receiver, permit);\n        let until = if stale {'),
        ('                return Ok(hit);',
         '                emit_deadline_state(self, &state, &key, observer_client, "warm", Some(&hit));\n                return Ok(hit);'),
    )
    for before, after in edits:
        require(text.count(before) == 1, 'deadline native pool anchor changed')
        text = text.replace(before, after)
    return text + '\n' + (ROOT / RUST_PROBE).read_text()


def native_source(text):
    if '.lookup_with_request(' in text:
        call = '.lookup_with_request(\n                key,\n                lookup_address,\n                ingress.deadline,\n'
        require(text.count(call) == 1, 'deadline native caller anchor changed')
        return text.replace(call, call + '                Some(ingress.peer.ip()),\n')
    before = '.lookup_with_address(key, lookup_address, ingress.deadline)'
    require(text.count(before) == 1, 'deadline native caller anchor changed')
    return text.replace(before, '.lookup_with_address(key, lookup_address, ingress.deadline, Some(ingress.peer.ip()))')
