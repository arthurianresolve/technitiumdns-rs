"""Check the stock daemon's DNSCrypt diagnostic separately from numeric counters."""

from compare_policy_lists import require


def check_dnscrypt_ownership(budget, *, reported):
    # DNSCrypt ownership is a separate record from the native resolver budget.
    key = 'dnscrypt_state_ownership'
    if reported:
        require(budget.get(key) == {'unavailable': 'true', 'reason': 'feature_disabled'},
                'stock DNSCrypt ownership observation differs')
    else:
        require(key not in budget, 'unexpected DNSCrypt ownership in historical budget')
