"""Check actual original/native route settings against a frozen capture recipe."""

import json

from replay_resolver_service import require


def audit_route_settings(row, folder, role, position, spec, fixture):
    mode = {'udp': 'udp', 'tcp': 'tcp', 'dot': 'tls', 'doh': 'https'}[row['transport']]
    if role == 'original':
        config = json.loads((folder / 'inputs.json').read_bytes())
        peer = ('https://peer.lab.example.com:8854/dns-query (127.0.0.11:8854)' if row['transport'] == 'doh' else
                'peer.lab.example.com:8854 (127.0.0.11:8854)' if row['transport'] == 'dot' else '127.0.0.11:8854')
        require(config['max_source'] == spec['maximum'] and config['ecs_family'] == row['family'] and
                config['name'] == spec['name'][:-1] and config['zone'] == spec['zone'][:-1] and
                config['peer'] == peer and config['transport'] == mode and
                config['trials'][0]['validation'] is row['validating'], 'route actual original settings differ')
    else:
        config = json.loads((folder / 'resolver.json').read_bytes())
        require(len(config['views']) == 1 and config['views'][0]['clients'] == ('0.0.0.0/0' if row['family'] == 4 else '::/0') and
                config['limits'] == {f"max_ecs_v{row['family']}": spec['maximum']},
                'route actual native view or cap differs')
        view = config['views'][0]
        target = view['default'] if position == 'default' else view['rules'][0]['target'] if position == 'conditional' else view['forwarders'][0]['target']
        require(target['ecs'] is True and target['validate'] is row['validating'] and
                target['fixture_key'] == list(bytes.fromhex(fixture['anchor_hex'])) and target['mode'] == mode and
                target['address'] == '127.0.0.11:8854' and
                target.get('tls_name') == (spec['tls_name'] if row['transport'] in ('dot', 'doh') else None),
                'route actual native validation, target or trust differs')
        if position != 'default':
            require(view['default']['address'] == '127.0.0.12:8854' and view['default']['validate'] is False,
                    'route actual competing default differs')
            if position == 'conditional':
                require(view['rules'][0]['domains'] == [spec['zone'][:-1]], 'route actual conditional domain differs')
            else:
                require(view['forwarders'][0]['name'] == 'blue' and
                        view['rules'][0]['domains'] == [spec['zone'][:-1], 'rule-control.test'] and
                        view['rules'][0]['target'] == view['default'], 'route actual named binding differs')
