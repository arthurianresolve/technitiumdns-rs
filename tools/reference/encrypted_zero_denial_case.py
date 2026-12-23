"""Frozen encrypted route extension of the independent signed UDP denial workload."""

import hashlib
import json

from signed_zero_denial_case import ROOT, load_spec as base_spec, profiles as base_profiles
from signed_zero_denial_case import runner_source as base_runner, source_paths as base_sources
from replay_resolver_service import require


INPUT = 'evidence/s05/encrypted-zero-denial/inputs.json'
SOURCES = (INPUT, 'tools/reference/encrypted_zero_denial_case.py',
           'tools/reference/capture_encrypted_zero_denial.py')


def load_spec():
    extension = json.loads((ROOT / INPUT).read_bytes())
    require(extension['parent_workload'] == 'evidence/s05/signed-zero-denial/inputs.json' and
            hashlib.sha256((ROOT / extension['parent_workload']).read_bytes()).hexdigest() == extension['parent_sha256'],
            'encrypted zero-denial parent workload differs')
    require(type(extension['fallback']['ttl']) is int and extension['fallback']['ttl'] == 0,
            'encrypted zero-denial readiness controls must not retain an answer')
    return base_spec() | extension | dict(transport='encrypted')


def profiles(spec):
    for transport in spec['transports']:
        for profile in base_profiles(spec):
            yield transport, *profile


def source_paths(commit):
    return list(dict.fromkeys((*base_sources(commit), *SOURCES)))


def runner_source(source, position):
    require(position in ('default', 'conditional', 'native'), 'unknown encrypted zero-denial route position')
    source = base_runner(source)
    if position != 'default':
        before = 'server.Forwarders = [NameServerAddress.Parse(spec.GetProperty("peer").GetString()!, protocol)];'
        require(source.count(before) == 1, 'encrypted zero-denial forwarder anchor differs')
        source = source.replace(before, '''if (server.AuthZoneManager.CreateForwarderZone(spec.GetProperty("zone").GetString()!, protocol,
        spec.GetProperty("peer").GetString()!, validation, DnsForwarderRecordProxyType.NoProxy, null!, 0, null!, null!, null!) is null)
    throw new InvalidOperationException("Unable to create the isolated encrypted forwarder zone");''')
    before = 'new { process = Environment.ProcessId, scenario, validation, assemblies,'
    require(source.count(before) == 1, 'encrypted zero-denial identity anchor differs')
    return source.replace(before, '''new { process = Environment.ProcessId,
    runtime = Environment.Version.ToString(),
    framework = System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription,
    scenario, validation, assemblies,''')


def route_index(position):
    return {'default': 0, 'conditional': 1, 'native': 2}[position]
