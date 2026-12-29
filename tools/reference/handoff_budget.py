"""Check the stock daemon's DNSCrypt diagnostic separately from numeric counters."""

from compare_policy_lists import require


def check_dnscrypt_ownership(budget, *, reported):
    # The diagnostic was added without changing native_resource_budget version 6.
    key = 'dnscrypt_state_ownership'
    if reported:
        require(budget.get(key) == {'unavailable': 'true', 'reason': 'feature_disabled'},
                'stock DNSCrypt ownership observation differs')
    else:
        require(key not in budget, 'unexpected DNSCrypt ownership in historical budget')
