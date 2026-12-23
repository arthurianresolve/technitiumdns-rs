"""Verify positive fixture RRsets with dnspython, cryptography and MTL-LDNS."""

import ctypes
import time

import dns.dnssec
from dns.rdatatype import DNSKEY, DS, RRSIG
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PublicKey

from replay_resolver_service import require


class MtlVerifier:
    def __init__(self, path):
        self.library = ctypes.CDLL(str(path))
        pointer = ctypes.c_void_p
        functions = {
            'ldns_rr_new_frm_str': ([ctypes.POINTER(pointer), ctypes.c_char_p, ctypes.c_uint32, pointer, pointer], ctypes.c_int),
            'ldns_rr_list_new': ([], pointer),
            'ldns_rr_list_push_rr': ([pointer, pointer], ctypes.c_bool),
            'ldns_rr_list_deep_free': ([pointer], None),
            'ldns_rr_free': ([pointer], None),
            'ldns_verify_rrsig_keylist_time': ([pointer, pointer, pointer, ctypes.c_long, pointer], ctypes.c_int),
            'ldns_get_errorstr_by_id': ([ctypes.c_int], ctypes.c_char_p),
            'ldns_version': ([], ctypes.c_char_p),
            'ldns_dnssec_mtl_ladder_cache_init': ([ctypes.c_uint32], None),
        }
        for name, (arguments, result) in functions.items():
            function = getattr(self.library, name)
            function.argtypes, function.restype = arguments, result
        self.version = self.library.ldns_version().decode()
        self.library.ldns_dnssec_mtl_ladder_cache_init(128)

    def record(self, owner, ttl, kind, value):
        record = ctypes.c_void_p()
        text = f'{owner} {ttl} IN {kind} {value}'.encode('ascii')
        status = self.library.ldns_rr_new_frm_str(ctypes.byref(record), text, ttl, None, None)
        require(status == 0 and record.value is not None, 'MTL-LDNS could not parse a fixture record')
        return record

    def records(self, rrset):
        records = self.library.ldns_rr_list_new()
        require(records is not None, 'MTL-LDNS could not allocate a fixture RRset')
        for value in rrset:
            record = self.record(rrset.name.to_text(), rrset.ttl, dns.rdatatype.to_text(rrset.rdtype), value.to_text())
            require(self.library.ldns_rr_list_push_rr(records, record), 'MTL-LDNS could not append a fixture record')
        return records

    def verify(self, rrset, signature, keys, now):
        records, public = self.records(rrset), self.records(keys)
        proof = self.record(rrset.name.to_text(), rrset.ttl, 'RRSIG', signature.to_text())
        try:
            status = self.library.ldns_verify_rrsig_keylist_time(records, proof, public, now, None)
            require(status == 0, 'MTL-LDNS positive signature check failed: ' + self.library.ldns_get_errorstr_by_id(status).decode())
        finally:
            self.library.ldns_rr_free(proof)
            self.library.ldns_rr_list_deep_free(public)
            self.library.ldns_rr_list_deep_free(records)


def verify_fixture(messages, root_key, mtl, *, now=None):
    if now is None:
        now = int(time.time())
    keys = {reply.question[0].name: next(rrset for rrset in reply.answer if rrset.rdtype == DNSKEY)
            for reply in messages if reply.question[0].rdtype == DNSKEY}
    require(len(keys) == 4 and any(key.algorithm == 15 and key.key == root_key for key in keys[dns.name.root]),
            'positive fixture independent root identity differs')
    algorithms, proofs = set(), 0
    for reply in messages:
        for signatures in reply.answer:
            if signatures.rdtype != RRSIG:
                continue
            for signature in signatures:
                data, = [rrset for rrset in reply.answer if rrset.rdtype == signature.type_covered]
                public = keys[signature.signer]
                require(signature.inception <= now < signature.expiration, 'positive fixture signature time window differs')
                if signature.algorithm == 18:
                    key, = [key for key in public if key.algorithm == 18 and dns.dnssec.key_id(key) == signature.key_tag]
                    signed = dns.dnssec._make_rrsig_signature_data(data, signature)
                    MLDSA44PublicKey.from_public_bytes(key.key).verify(signature.signature, signed)
                elif signature.algorithm == 19:
                    mtl.verify(data, signature, public, now)
                else:
                    dns.dnssec.validate_rrsig(data, signature, keys, now=now)
                algorithms.add(signature.algorithm)
                proofs += 1
        if reply.question[0].rdtype == DS:
            records, = [rrset for rrset in reply.answer if rrset.rdtype == DS]
            for record in records:
                require(any(dns.dnssec.make_ds(records.name, key, 'SHA256') == record
                            for key in keys[records.name] if key.algorithm == record.algorithm),
                        'positive fixture authenticated DS does not match its public key')
    return dict(algorithms=sorted(algorithms), verified_signatures=proofs, root_matches=True,
                ds_matches=True, verifier='dnspython + cryptography ML-DSA-44 + MTL-LDNS')
