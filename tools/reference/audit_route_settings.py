"""Check actual original/native route settings against a frozen capture recipe."""

import ipaddress
import json

from replay_resolver_service import require


def endpoint(address, port):
    return f'[{address}]:{port}' if ipaddress.ip_address(address).version == 6 else f'{address}:{port}'


def audit_route_settings(row, folder, role, position, spec, fixture, *, view_clients=None, original_app_sha=None):
    mode = {'udp': 'udp', 'tcp': 'tcp', 'dot': 'tls', 'doh': 'https'}[row['transport']]
    upstream = spec.get('upstream', {})
    primary = endpoint(upstream.get('primary', '127.0.0.11'), upstream.get('primary_port', 8854))
    fallback = endpoint(upstream.get('fallback', '127.0.0.12'), upstream.get('fallback_port', 8854))
    maximum = spec['maximum'] if 'maximum' in spec else spec['clients'][str(row['family'])]['maximum']
    if role == 'original':
        config = json.loads((folder / 'inputs.json').read_bytes())
        peer = (f'https://{spec["tls_name"]}:8854/dns-query ({primary})' if row['transport'] == 'doh' else
                f'{spec["tls_name"]}:8854 ({primary})' if row['transport'] == 'dot' else primary)
        require(config['max_source'] == maximum and config['ecs_family'] == row['family'] and
                config['name'] == spec['name'][:-1] and config['zone'] == spec['zone'][:-1] and
                config['peer'] == peer and config['transport'] == mode and
                config['trials'][0]['validation'] is row['validating'], 'route actual original settings differ')
        if original_app_sha is not None:
            require(config['app_sha256'] == original_app_sha and config['view_clients'] == spec['view_clients'],
                    'route actual original app or group bindings differ')
        return

    config = json.loads((folder / 'resolver.json').read_bytes())
    clients = view_clients if view_clients is not None else ['0.0.0.0/0' if row['family'] == 4 else '::/0']
    require([view['clients'] for view in config['views']] == clients and
            config['limits'][f"max_ecs_v{row['family']}"] == maximum, 'route actual native views or cap differ')
    if view_clients is None:
        require(config['limits'] == {f"max_ecs_v{row['family']}": maximum}, 'route unexpected limits differ')
    source = '::1' if spec.get('upstream_family') == 6 else None
    for view in config['views']:
        target = (view['default'] if position == 'default' else view['rules'][0]['target']
                  if position == 'conditional' else view['forwarders'][0]['target'])
        require(target['ecs'] is True and target['validate'] is row['validating'] and
                target['fixture_key'] == list(bytes.fromhex(fixture['anchor_hex'])) and target['mode'] == mode and
                target['address'] == primary and target.get('source') == source and
                target.get('tls_name') == (spec['tls_name'] if row['transport'] in ('dot', 'doh') else None),
                'route actual native validation, target, source or trust differs')
        if position != 'default':
            require(view['default']['address'] == fallback and view['default']['validate'] is False and
                    view['default'].get('source') == source, 'route actual competing default differs')
            if position == 'conditional':
                require(view['rules'][0]['domains'] == [spec['zone'][:-1]], 'route actual conditional domain differs')
            else:
                require(view['forwarders'][0]['name'] == 'blue' and
                        view['rules'][0]['domains'] == [spec['zone'][:-1], 'rule-control.test'] and
                        view['rules'][0]['target'] == view['default'], 'route actual named binding differs')
