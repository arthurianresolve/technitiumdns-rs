"""Audit individual LLVM 23 raw counter blocks before merging profiles.

Historical images use pinned layouts. Current images derive their layout from
the retained profile and require its ELF build ID and binary hash to match the
exact executable. No merged count is projected onto a physical copy.
"""

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import struct

from compare_policy_lists import require
from s03_linked_counters import PROFILE


# Raw v11 header, one padded GNU build ID, and the linked data and name
# sections. Only the two relocated address fields vary across processes.
HEADER = struct.Struct('<19Q')
ELF_HEADER = struct.Struct('<16sHHIQQQIHHHHHH')
ELF_PROGRAM_HEADER = struct.Struct('<IIQQQQQQ')
NOTE_HEADER = struct.Struct('<III')
UINT64 = 2**64


@dataclass(frozen=True)
class Layout:
    records: int
    counters: int
    names: int
    counter_delta: int
    address_delta: int
    build_id: bytes
    data_sha: str | None
    names_sha: str | None


LAYOUTS = {
    'be94763140c7c795cdc37310c979f7259e3c6091c7faed5e02941d41dcf52d14': Layout(
        52719, 105571, 1245154, 844568, 20587904, bytes.fromhex('0b865760673e7dd0e3353d01e0afe4edadc3517a'),
        '8dfeddd14978c2ab17a464f7740a9051b0a2d95f008eb31cac86ce4683a61981',
        '82ddee4e624c1ad07297b2f089499beffe9a028c4f3d0a039238c92830935b21'),
    '50a3a033dfa1f7d9c1ba36cfe74878b4a7a93d28693eaecd35b0fb0e1e2293b5': Layout(
        52731, 105554, 1248392, 844432, 20586432, bytes.fromhex('ea61bfdc2f378282f9797c2074082ed3f9699dae'),
        'c18cefecfa7d0ee4df7313f847dc8ca5111972c80de8e8157501067e812c091d',
        '4fb6b713fa1696ea421da2396ba730a2fc53ac0c849a5fe25c5da52bed46b1e0'),
    '5f259ecb3f5ede5bb2aae4938e665497de2095fa350f3d9b7d21264924d7267b': Layout(
        52766, 105663, 1248118, 845304, 20533712, bytes.fromhex('9b1026fa865c6b6b6bde22881a53ca4f7ddcc545'),
        '0a53881125089a759b3d2269541f42de680fe11ebaf33b60005edf8cc718880a',
        'd8a43bfb14740c95085d71ea91007654e02d0c6c8e6ff6da1f5492d67b320409'),
    'c2d2da797076c854e1cb32e70df62d8b8d5a3561ebca2128d9ef01e246f4b76d': Layout(
        52766, 105663, 1248118, 845304, 20533712, bytes.fromhex('a238b9daf2f59de8db7c9ddfb3b6655851eac09c'),
        'd5b7aef8fb3c47adb788e95c59fc3307fe8aa080bd5aa55b97b59d06da96bd57',
        'd8a43bfb14740c95085d71ea91007654e02d0c6c8e6ff6da1f5492d67b320409'),
    '4da0716d0e5eee702850f793fd5c62a2978f7ad8441c65d5f644d674a57b9b71': Layout(
        52729, 105558, 1249302, 844464, 20581984, bytes.fromhex('ff00436cf7cd350e75b1c70ed066959639fb987a'),
        'f42851e6b261a505817cd8eba5264acaf641ee3533a1569978f0d7cb66323271',
        'a93fb3d5771618b726a6c7730a5f4926785c57c7add68e193ebe3ee30d74fc1e'),
    '307b98c2855cb493e269b6a67334d14b703f88d38794dbf2bc19e6de10f6716b': Layout(
        51915, 104023, 1233230, 832184, 20286592, bytes.fromhex('7697c2ffb7d23afa90bf8400a554b3ba75f3d764'),
        'bb345b148eeb10c747a993ea3b06999f84777ffbf72da03443342d8765b5e82b',
        '612d6e998e6d231e643b9b061ad8c9f81af213c288ad6debc61bd546ed68bf5b'),
    '4f59bcf2ecdbb539e688ad0b54cf33cd4590a0020c3069372ff5b2543ebc35a5': Layout(
        52424, 104994, 1242401, 839952, 20441448, bytes.fromhex('6e325303ac12b9d8fbd3669dcb1e386996759c70'),
        '60964ec1a18010ea3368c27cb897cb4279f409afc994f3fc3b15f232313a4134',
        '7ae09ce2ee29d3ff7c64e3cfca642dbd4b90705fb352fa604a3c9ffe72729e00'),
    '8dfff0f0972b48ca1f8f0b6e87abcdd8f0751c22f9cd05231f82328702079d1b': Layout(
        51915, 104023, 1233230, 832184, 20286592, bytes.fromhex('85668a68a60c5aad593f5927baa83f77fb487244'),
        'd1176bf4a50dc89eab0d7cbbd0ab98b353d7d40d42636f88b5dbbed8629358d2',
        '612d6e998e6d231e643b9b061ad8c9f81af213c288ad6debc61bd546ed68bf5b'),
    '9761f3b2bba50e1574e967ffd3d64f0ae35635e2d66b84d149201fe943a49bb9': Layout(
        51912, 104019, 1233360, 832152, 20285720, bytes.fromhex('af885707e2c9507b51ec0eb191a509ed1db52768'),
        'a52150e456d60ff155bdead77cda049e9595661fd979611b1ebfd83f1b440c65',
        '928ca566e07594a6eba360215856c91cc97d0c3690027a848d78031568208133'),
    'ae9c8f213582bc3ad9dcc99f4c10e3fd0430eeb5015d23d6065eef368e482147': Layout(
        51921, 104025, 1233700, 832200, 20282816, bytes.fromhex('ad0bacd1525debca0573ac7de9c854e9173266b0'),
        '2357ccac7f7b719ab1f618e7236890bd563c12b8ddc622bc6ebbb98867762661',
        'beda4f2f26d54e60710058f9793623c5d6a0ba376fb4db94e227a7bb09bcf302'),
    'b4661923c1abd4bc95f8f123510393096509c03c6a7fd73467e71952fff5e6ff': Layout(
        51921, 104025, 1233700, 832200, 20282816, bytes.fromhex('91550f7942c3cfcc1225c917ef686d47065b2efe'),
        'aebc76b71f7de852093164f71f670dd5abe33c4e4eb6ae64ab6a563b448e9f86',
        'beda4f2f26d54e60710058f9793623c5d6a0ba376fb4db94e227a7bb09bcf302'),
    'ae904043342ddc3d00c36e7554c9d7ae01ab2ab3253613be6e6a92ec65481431': Layout(
        51937, 104013, 1232604, 832104, 20263264, bytes.fromhex('c74e081b6606a864ca2c852fdcda0619eda5abcc'),
        '8345307fe3e0d47855fb4affe2170410a82ff190136f5bb03490d2689ba61ba6',
        '91216742caa2ce7452d2751777737d49f6d48ad3b3613d1bf559109ce614bfe7'),
    'dbcfacb4ba7878a056ba0ef8448e9a0b34dfa30fc1000e30d0d838a3c87af47c': Layout(
        51945, 104041, 1233924, 832328, 20258496, bytes.fromhex('a547fe177f5ca556cf9659ed98cf39d27db9677f'),
        '9db75bd9d5175c07391367646caf987d831b059b5685d4ead1a4e44c6ea3b4e6',
        '256d16a9243a5cb1c96f2cd3f6a368368518a16370d3b580f3379e5f826e4dfd'),
    'bca7327ef23cc559139300790ac5afdd554676ec794ed524a12ebe276db68968': Layout(
        51773, 103774, 1230823, 830192, 20221216, bytes.fromhex('e29c49f9127b1004a709f19bafcce880127fc487'),
        'e62634b3939acc9c780f0cdb69285e5e1dc36380ef86d3c770692b77d8c37928',
        'ad37f0c02601f8410f6f32e80c6119dc1d8030b1aa1f4c60e36a336999e1df07'),
    '4e1300a7763cd3c56c54f9e07573f3652d7d2f3e6cd7fe11d3f1848a755cd18b': Layout(
        51699, 103648, 1227546, 829184, 20254408, bytes.fromhex('229013974fead3471f9a24d637d25add7f77a43b'),
        'f6aa9455593a603612dd821d9f371e815d9de32e5ef3b0aae755348c6909e68b',
        '8ca06e62b0117740b47302df5c128d69a2c9dae3f9b39bb0e48bbd9789ce1893'),
    'afb559ec236031a827be24d0d927583eb343e6d10023e51476891b559e3b6198': Layout(
        51643, 103556, 1223221, 828448, 20246792, bytes.fromhex('b2ee3ccde32e8a2abed7bd78181557da6ab2c870'),
        'c42d3b60d4f5cb8dc5cac0e449f1a13e6cc98ce208fe32e6ce119dbf6e2cb267',
        '323484e3845b1ae37aa64234e02a7758daed698d20ff6be9aba5c22091660c64'),
    'ee9f36213864a6193a4c3331824de75ff5a4f164e7f9a2c35fa6f6745721f246': Layout(
        51643, 103555, 1223221, 828440, 20246720, bytes.fromhex('36f1449dc75fcc10d92a8e81882554c8ff4ebb31'),
        'dd5c6f3b05120647d059d3f751c30abcbe3f20f0e9faea5cd37302b99bf02e93',
        '323484e3845b1ae37aa64234e02a7758daed698d20ff6be9aba5c22091660c64'),
    '5abb069a9415d20e402558d5ae1a5c83046118bcc741dcd912945c50925d82d5': Layout(
        51639, 103546, 1222727, 828368, 20245816, bytes.fromhex('467deda64168534e160bd1db0376c78f21dc739e'),
        '9e042cc73d143c9186feab44c4218e4897fbf21fefeb4aaec1d2f4f0c63bc3d2',
        '4ea50b52f99e953207cead1996c307804cb5535320a15b5e49f730f96cdbc157'),
    '397b740b4a2d9ca03c2127eea1f4f4a58449be4e91b42b486d13f81d7d1d14ca': Layout(
        51601, 103460, 1223870, 827680, 20241856, bytes.fromhex('7719204af6f84d215f7349bf30e0cee1e21708bb'),
        'd01a8d49cf04e74f11728c349e14be628034302bc9c881a3f014e2c158ff4f2c',
        '9e91dcd3154c28f06dcfd2f3ee8b984bb7f2f1a63ff68fec4f443227864ebde7'),
    'ba0e85f29d8ba12c41f7cf4a4736f2909f2c69a013cc52f34f84cee78517abb7': Layout(
        51393, 103139, 1219284, 825112, 20167320, bytes.fromhex('cc69fa6e9cf414e6c1806dfa6798ee317bcdea86'),
        'f0d2649ea10c170ebe3fe52d881f0973a0795b245f19125dbbcb64145824dd80',
        '7f8f47bb2f0e7840643b1dd5fa49a677783f83504e65dcb184cb6bb07500d404'),
    'ccc7547cde8479510d3dd93613aed7d47a75113501f56f0f9715e8783084694b': Layout(
        51321, 102987, 1219943, 823896, 20137168, bytes.fromhex('6cace4c174917355f84e8519d868f10449d39726'),
        '0d92366a8a237851c38f693703e31456c93fcaa45d54198cec316f6301f05256',
        'fc90b970b605c1eba142e4d688812d697952ae0367a19bacb66d55a595f5e051'),
    '091abda5a5f2707be0d19655af8b4f118391c86013bdce3862de5093411a054b': Layout(
        51321, 102987, 1219943, 823896, 20137168, bytes.fromhex('544a6dcfe9c79b31ec09c78901e9f63d01774be3'),
        '0d92366a8a237851c38f693703e31456c93fcaa45d54198cec316f6301f05256',
        'fc90b970b605c1eba142e4d688812d697952ae0367a19bacb66d55a595f5e051'),
    '17f471c5764060613e14bc0c88e0c4bcaeb47c85ab61c2d0e90110a5d38e8841': Layout(
        50829, 101774, 1209516, 0xc6c70, 0x12f3070, bytes.fromhex('e32f6802e43b8b4ccdb9a80aa8d945be600e4f0d'),
        'a296d09c8a7f174bf48db6f9d48eebe058b0cd3ed6cb7012181d04207c630208',
        '0d956bd85a4ad24f51fe11deb49bc5e750e2ce0d29536a18355d6d206835e9dd'),
    'd6369a68dc700501fc0e7d426886f764428ef96447bc265a22d2a6119a5d5a1e': Layout(
        50820, 101740, 1208515, 0xc6b60, 0x12f1ac0, bytes.fromhex('97f9f06f226858c918ac54c64d9726e2a670090f'),
        '7697e6138a1b7340fcc2c92b7e729ba9fa3b556b03beb00ce40bdaacb8f51f92',
        '1cc8edf65613b1b05ede910dc6ccdd1b0c3de4a221a3f733b8ceb2b940c3c664'),
    'ba6de8aa75713eb7b08b6f6726394d1a215739b4935e94b258d4736fe121f294': Layout(
        50795, 101710, 1208160, 0xc6a70, 0x12f1c30, bytes.fromhex('6f2b42a580578b7d35df291821911919b83ada0c'),
        '3a723e2bd0504e6e6008d6334ec5d227396813f7647bb4fafd56d8e90c6700f7',
        'cb9924c8d1c599adbd56d142b0cda0985dc1b4e6b67930344b4e281f497f35fb'),
    'd9a9bc6ca2cd1b0b9077e59a4462b3e1091412f82f9fdbbf6138c88bdd6a50c4': Layout(
        50773, 101666, 1204631, 0xc6910, 0x12ec3d8, bytes.fromhex('5ad2e80945ccbda43f6dcb7f3695e9eda2324e9d'),
        '79eb56e00f822878ad7af8490e05bd96b7bbec614ca82af640e69f70afe29fc1',
        '6d74a0b985e23afca403d1e4fbd9bc3760fb12b5ef964c4360fb5a2c5d0738c2'),
    '82353f22f09665cbae0f2f9e0697f0d1cd0c3d65fa2d7745ef076a89b824bf06': Layout(
        50092, 100148, 1198359, 0xc39a0, 0x12a1ad8, bytes.fromhex('74c3451f69fea6776be6067f57c2d2678bfff24c'),
        'b501721a6a5741b907bbd511114cd753c55c12a8add33c2fdea3ae7ad5ce1935',
        '4f548a527b9b9128403ee524214dcd4b62b5f00a6387efdd188357359910bde5'),
    '63f631dc962a1a533bec64971075fa79843605486918467d740a65e38e5ccd3c': Layout(
        49908, 99669, 1194851, 0xc2aa8, 0x1279980, bytes.fromhex('cddc8ddf7e6368533b8cb414d6bd1b160323291a'),
        '6efb57a87932574b80e5defe49f1960892cf37fdee47ae63815b84f3ae6ddeca',
        'd0cde254f1ec816f5b56bd9dfb618a53f79e41e0fae3c1784a8e60c55402d6ef'),
    '582ebd57c158ab51bbfe91ef5b940fc1ee8844e1f99e9f28af161301427c142e': Layout(
        49999, 99835, 1195731, 0xc2fd8, 0x12809e8, bytes.fromhex('10c3ab1af85d54b0f6570b796c8d64b241a32e3b'),
        '67be190b21472640721dbc4bf94a281208c51c3cc354f7cafb5e6f0cbca5b71d',
        '888ea5bac00a81741f4ca68fbffe6583097ec2b5e7efd6fac55c42ada0b241c1'),
    'b8d7a14217985e72d5cefdeed9aadcc6a171dde37da1a55265abb417648c3fae': Layout(
        50772, 101581, 1209503, 0xc6668, 0x12e58d8, bytes.fromhex('794a8871e4d283c98aa0fc450d98448e7848a35c'),
        '6a009c415a16413cb7f8318871b9162908c0d8d349de18b947f9e13a32aadbcd',
        'cf4d480ed6758b6afdfbacb719ccfdab06c90d27a2b5f738a816e87b97ecf2b5'),
    '05f4df737ba9c9f996afbb5dd18473a289791ab07666d24dc8905c79e3a86992': Layout(
        50783, 101650, 1207025, 0xc6890, 0x12ea950, bytes.fromhex('60860583797520680e7528ba649cbe32ddea0646'),
        '9e804bc362117468b091e70ffb0b8335b9a77e9f1f015bb7e2fac56a493a14da',
        '86765cbaa01c38a2c35d1d6c0183a0943b8e58e48c51756dd982c598636bc8b3'),
}


def _elf_build_id(data):
    """Read the GNU build ID from Linux x86_64 ELF bytes."""
    require(len(data) >= ELF_HEADER.size, 'truncated physical profile executable')
    header = ELF_HEADER.unpack_from(data)
    ident = header[0]
    require(ident[:4] == b'\x7fELF' and ident[4:6] == b'\x02\x01'
            and header[2] == 62, 'unsupported physical profile executable format')
    offset, entry_size, count = header[5], header[9], header[10]
    require(entry_size >= ELF_PROGRAM_HEADER.size and
            offset + entry_size * count <= len(data), 'ELF program header table differs')
    for index in range(count):
        row = ELF_PROGRAM_HEADER.unpack_from(data, offset + index * entry_size)
        if row[0] != 4:
            continue
        start, size = row[2], row[5]
        require(start + size <= len(data), 'ELF note segment exceeds executable')
        cursor, end = start, start + size
        while cursor + NOTE_HEADER.size <= end:
            name_size, desc_size, kind = NOTE_HEADER.unpack_from(data, cursor)
            cursor += NOTE_HEADER.size
            name_end = cursor + name_size
            desc_start = (name_end + 3) & ~3
            desc_end = desc_start + desc_size
            next_note = (desc_end + 3) & ~3
            require(next_note <= end, 'truncated ELF note record')
            name = data[cursor:name_end].rstrip(b'\0')
            if name == b'GNU' and kind == 3:
                return data[desc_start:desc_end]
            cursor = next_note
    raise ValueError('GNU build ID is missing from physical profile executable')


def executable_identity(binary):
    """Hash and identify the same executable bytes."""
    image = Path(binary).read_bytes()
    return sha256(image).hexdigest(), _elf_build_id(image)


def binary_build_id(binary):
    return executable_identity(binary)[1]


def profile_layout(raw, binary, *, executable_build_id=None):
    """Derive a current profile layout and bind it to its exact executable."""
    require(len(raw) >= HEADER.size, 'truncated physical profile header')
    h = HEADER.unpack_from(raw)
    require(h[0] == 0xff6c70726f667281 and h[1] == 11 and h[2] == 32
            and h[4] == 0 and not any(h[6:12]) and h[16:] == (0, 0, 2),
            'unsupported physical profile header')
    start = HEADER.size + h[2]
    require(start <= len(raw), 'physical profile build ID exceeds input')
    build_id_size, build_id = struct.unpack_from('<Q20s4x', raw, HEADER.size)
    selected_build_id = binary_build_id(binary) if executable_build_id is None else executable_build_id
    require(0 < build_id_size <= len(build_id) and build_id[:build_id_size] == selected_build_id,
            'physical profile build ID differs from executable')
    counters = start + h[3] * PROFILE.size
    names = counters + h[5] * 8
    end = names + h[12]
    require(end <= len(raw), 'physical profile sections exceed input')
    return Layout(h[3], h[5], h[12], UINT64 - h[13],
                  UINT64 - (h[14] + h[15]) % UINT64, build_id[:build_id_size],
                  None, None)


def sections(raw, binary_sha, binary=None):
    if binary is None:
        require(binary_sha in LAYOUTS, 'wrong physical profile executable')
        layout = LAYOUTS[binary_sha]
    else:
        executable_sha, build_id = executable_identity(binary)
        require(executable_sha == binary_sha, 'physical profile executable hash differs')
        layout = profile_layout(raw, binary, executable_build_id=build_id)
    require(len(raw) >= HEADER.size, 'truncated physical profile header')
    h = HEADER.unpack_from(raw)
    require(h[:14] == (0xff6c70726f667281, 11, 32, layout.records, 0, layout.counters,
                       0, 0, 0, 0, 0, 0, layout.names,
                       UINT64 - layout.counter_delta) and h[16:] == (0, 0, 2)
            and h[15] > 0 and (h[14]+h[15]) % UINT64 == UINT64 - layout.address_delta,
            'unsupported physical profile layout')
    start = HEADER.size+h[2]
    require(raw[HEADER.size:start] == struct.pack('<Q20s4x', len(layout.build_id), layout.build_id),
            'physical profile build ID differs')
    counters = start+h[3]*PROFILE.size
    names = counters+h[5]*8
    end = names+h[12]
    require(len(raw) == end+(-end % 8) and not any(raw[end:]), 'physical profile length or padding differs')
    data = memoryview(raw)[start:counters]
    if layout.data_sha is not None or layout.names_sha is not None:
        require(layout.data_sha is not None and layout.names_sha is not None and
                sha256(data).hexdigest() == layout.data_sha and
                sha256(raw[names:end]).hexdigest() == layout.names_sha,
                'pinned physical profile records or names differ from the executable')
    return data, memoryview(raw)[counters:names], h[13]-UINT64


def branches(mapping, values):
    """Evaluate the validated mapping's expression DAG in one block only."""
    expressions = mapping['expressions']
    require(mapping['counter_ids'] == list(range(len(values))) and len(expressions) <= 9,
            'unsupported physical counter expression domain')
    resolved = {0: 0, **{(i << 2) | 1: n for i, n in enumerate(values)}}

    def evaluate(encoded, depth=0):
        if encoded in resolved:
            return resolved[encoded]
        index, tag = divmod(encoded, 4)
        require(depth < len(expressions) and tag in (2, 3) and 0 <= index < len(expressions),
                'invalid or cyclic physical expression')
        first, second = expressions[index]
        left, right = evaluate(first, depth+1), evaluate(second, depth+1)
        result = left-right if tag == 2 else left+right
        require(0 <= result < UINT64, 'physical counter expression underflow or overflow')
        resolved[encoded] = result
        return result

    pairs = [[evaluate(r['true_counter']), evaluate(r['false_counter'])]
             for r in mapping['regions'] if r['kind'] == 4]
    require(all(sum(pair) <= values[0] for pair in pairs), 'branch count exceeds physical function entries')
    return pairs


def read(raw, disposition, *, binary=None):
    """Use only physical records from a validated mapping disposition.

    Pinned layouts also verify whole-section digests. For current images, the
    executable identity is checked above and each selected physical record is
    checked against the current mapping below.
    """
    data, counters, delta = sections(raw, disposition['binary_sha256'], binary)
    results = {}
    for symbol, row in disposition['functions'].items():
        mapping = row['live_mapping']
        copies = []
        for block in row['physical_counter_records']:
            index = block['physical_record']
            require(0 <= index < len(data)//PROFILE.size, 'physical record exceeds available data')
            ref, cfg, pointer, count = PROFILE.unpack_from(data, index*PROFILE.size)
            first = index*PROFILE.size + pointer - delta
            require(ref == int(mapping['name_ref'], 16) and cfg == int(mapping['cfg'], 16)
                    and block['cfg'] == mapping['cfg'] and count == block['count']
                    and first == block['first_counter']*8 and 0 <= first <= len(counters)-8*count,
                    'physical counter record attribution differs')
            values = struct.unpack_from(f'<{count}Q', counters, first)
            copies.append(dict(physical_record=index, counters=list(values), branches=branches(mapping, values)))
        results[symbol] = copies
    return results
