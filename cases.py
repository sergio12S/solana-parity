# Each case builds one transaction for one side. Setup inside a case must work on both sides.
@case
def transfer_ok(s, me):
    """An ordinary transfer"""
    return s.sign([transfer(me.pubkey(), key('b1').pubkey(), 5_000_000)], [me])
@case
def transfer_too_much(s, me):
    """More lamports than there are"""
    return s.sign([transfer(me.pubkey(), key('b1').pubkey(), 5 * 10**9)], [me])
@case
def transfer_below_rent(s, me):
    """The receiver would hold less than the rent minimum"""
    return s.sign([transfer(me.pubkey(), key('b2').pubkey(), 10)], [me])
@case
def payer_left_below_rent(s, me):
    """The payer would keep a few lamports, less than the rent minimum"""
    return s.sign([transfer(me.pubkey(), key('b1').pubkey(), 10**9 - 5000 - 100)], [me])
@case
def payer_without_money(s, me):
    """The fee payer does not exist"""
    return s.sign([memo(b'hi')], [key('nobody')]), {'never_lands': True}
@case
def unknown_program(s, me):
    """A program that does not exist"""
    return s.sign([I(key('noprog').pubkey(), b'', [])], [me])
@case
def not_a_program(s, me):
    """An ordinary account is called as a program"""
    s.fund(key('plain').pubkey())
    return s.sign([I(key('plain').pubkey(), b'', [])], [me])
@case
def create_existing(s, me):
    """Create an account that exists"""
    n = key('exists'); s.fund(n.pubkey())
    return s.sign([create(me.pubkey(), n.pubkey(), 10**7, 10, SYS)], [me, n])
@case
def create_too_large(s, me):
    """Create an account of more than 10 MiB"""
    n = key('large')
    return s.sign([create(me.pubkey(), n.pubkey(), 10**7, 10485761, SYS)], [me, n])
@case
def allocate_and_look(s, me):
    """Allocate, assign and read the account back"""
    n = key('alloc')
    return s.sign([create(me.pubkey(), n.pubkey(), 5 * 10**6, 33, MEMO)], [me, n]), {'look': [n.pubkey()]}
@case
def system_garbage(s, me):
    """Data that is no instruction of the system program"""
    return s.sign([I(SYS, u32(99), [M(me.pubkey(), True, True)])], [me])
@case
def memo_with_signer(s, me):
    """A memo with a signer, logs and compute units"""
    return s.sign([memo('grüße'.encode(), me.pubkey())], [me])
@case
def memo_not_utf8(s, me):
    """A memo that is not UTF-8"""
    return s.sign([memo(b'\xff\xfe\xfd')], [me])
@case
def out_of_units(s, me):
    """The compute limit is too small"""
    return s.sign([limit(500), memo(b'x' * 200, me.pubkey())], [me])
@case
def limit_twice(s, me):
    """Two compute limits in one transaction"""
    return s.sign([limit(5000), limit(6000), transfer(me.pubkey(), key('b1').pubkey(), 1)], [me])
@case
def budget_garbage(s, me):
    """An unknown instruction of the compute budget"""
    return s.sign([I(CB, b'\x09\x01', [])], [me])
@case
def heap_not_a_multiple(s, me):
    """A heap that is no multiple of 1024"""
    return s.sign([I(CB, u8(1) + u32(40000), []), transfer(me.pubkey(), key('b1').pubkey(), 1)], [me])
@case
def priority_fee(s, me):
    """A priority fee is rounded and charged"""
    return s.sign([limit(1777), price(333_333), transfer(me.pubkey(), key('b1').pubkey(), 7)], [me])
@case
def data_limit_too_small(s, me):
    """The limit of loaded account data is too small"""
    return s.sign([I(CB, u8(4) + u32(10), []), memo(b'x')], [me])
@case
def data_limit_zero(s, me):
    """The limit of loaded account data is zero"""
    return s.sign([I(CB, u8(4) + u32(0), []), memo(b'x')], [me])
@case
def old_blockhash(s, me):
    """A blockhash nobody knows"""
    return s.sign([memo(b'x')], [me], blockhash=Hash(sha256(b'none').digest())), {'never_lands': True}
@case
def old_blockhash_replaced(s, me):
    """A blockhash nobody knows, replaced by the simulation"""
    return s.sign([memo(b'x')], [me], blockhash=Hash(sha256(b'none').digest())), {'never_lands': True, 'replace': True}
@case
def bad_signature(s, me):
    """A signature that does not fit"""
    t = s.sign([memo(b'x')], [me])
    return T.populate(t.message, [Signature(bytes(range(64)))]), {'never_lands': True, 'verify': True}
@case
def sent_twice(s, me):
    """The same transaction a second time"""
    t = s.sign([memo(b'once')], [me])
    s.wait(rpc(s.name, 'sendTransaction', [enc(t), {'encoding': 'base64', 'skipPreflight': True}])['result'])
    return t
@case
def nonce_used(s, me):
    """A durable nonce instead of a blockhash"""
    n = key('nonce1')
    s.do([create(me.pubkey(), n.pubkey(), s.rent(80), 80, SYS), I(SYS, u32(6) + bytes(me.pubkey()), [M(n.pubkey(), False, True), M(RECENT, False, False), M(RENT, False, False)])], [me, n])
    time.sleep(1.5)
    data = base64.b64decode(rpc(s.name, 'getAccountInfo', [str(n.pubkey()), {'encoding': 'base64', 'commitment': 'confirmed'}])['result']['value']['data'][0])
    adv = I(SYS, u32(4), [M(n.pubkey(), False, True), M(RECENT, False, False), M(me.pubkey(), True, False)])
    return s.sign([adv, transfer(me.pubkey(), key('b1').pubkey(), 3)], [me], blockhash=Hash(data[40:72]))
@case
def nonce_too_early(s, me):
    """A nonce is advanced twice in the same transaction"""
    n = key('nonce2')
    s.do([create(me.pubkey(), n.pubkey(), s.rent(80), 80, SYS), I(SYS, u32(6) + bytes(me.pubkey()), [M(n.pubkey(), False, True), M(RECENT, False, False), M(RENT, False, False)])], [me, n])
    time.sleep(1.5)
    adv = I(SYS, u32(4), [M(n.pubkey(), False, True), M(RECENT, False, False), M(me.pubkey(), True, False)])
    return s.sign([adv, adv], [me])
@case
def ed25519_garbage(s, me):
    """The Ed25519 program with broken offsets"""
    return s.sign([I(ED, b'\x01\x00' + b'\xff' * 14, [])], [me])
@case
def ed25519_wrong(s, me):
    """The Ed25519 program with a wrong signature"""
    off = struct.pack('<HHHHHHH', 48, 0xffff, 16, 0xffff, 112, 5, 0xffff)
    return s.sign([I(ED, b'\x01\x00' + off + bytes(me.pubkey()) + b'\x01' * 64 + b'hello', [])], [me])
@case
def secp256k1_garbage(s, me):
    """The secp256k1 program with too little data"""
    return s.sign([I(SECP, b'\x01', [])], [me])
@case
def secp256r1_garbage(s, me):
    """The secp256r1 program with too little data"""
    return s.sign([I(R1, b'\x01\x00', [])], [me])
@case
def token_mint(s, me):
    """Create a mint with the token program"""
    n = key('mint1')
    return s.sign([create(me.pubkey(), n.pubkey(), s.rent(82), 82, TOKEN), I(TOKEN, u8(20) + u8(6) + bytes(me.pubkey()) + b'\0', [M(n.pubkey(), False, True)])], [me, n]), {'look': [n.pubkey()]}
@case
def token_mint_poor(s, me):
    """A mint without enough rent"""
    n = key('mint2')
    return s.sign([create(me.pubkey(), n.pubkey(), 1000, 82, TOKEN), I(TOKEN, u8(20) + u8(6) + bytes(me.pubkey()) + b'\0', [M(n.pubkey(), False, True)])], [me, n])
@case
def token22_mint(s, me):
    """Create a mint with Token-2022"""
    n = key('mint3')
    return s.sign([create(me.pubkey(), n.pubkey(), s.rent(82), 82, T22), I(T22, u8(20) + u8(6) + bytes(me.pubkey()) + b'\0', [M(n.pubkey(), False, True)])], [me, n]), {'look': [n.pubkey()]}
@case
def ata_create(s, me):
    """An associated token account, with inner instructions"""
    n = key('mint4')
    s.do([create(me.pubkey(), n.pubkey(), s.rent(82), 82, TOKEN), I(TOKEN, u8(20) + u8(6) + bytes(me.pubkey()) + b'\0', [M(n.pubkey(), False, True)])], [me, n])
    a = P.find_program_address([bytes(me.pubkey()), bytes(TOKEN), bytes(n.pubkey())], ATA)[0]
    return s.sign([I(ATA, b'\x01', [M(me.pubkey(), True, True), M(a, False, True), M(me.pubkey(), False, False), M(n.pubkey(), False, False), M(SYS, False, False), M(TOKEN, False, False)])], [me]), {'look': [a]}
@case
def token_transfer_empty(s, me):
    """Move tokens that are not there"""
    n = key('mint5')
    a = P.find_program_address([bytes(me.pubkey()), bytes(TOKEN), bytes(n.pubkey())], ATA)[0]
    s.do([create(me.pubkey(), n.pubkey(), s.rent(82), 82, TOKEN), I(TOKEN, u8(20) + u8(6) + bytes(me.pubkey()) + b'\0', [M(n.pubkey(), False, True)]), I(ATA, b'\x01', [M(me.pubkey(), True, True), M(a, False, True), M(me.pubkey(), False, False), M(n.pubkey(), False, False), M(SYS, False, False), M(TOKEN, False, False)])], [me, n])
    return s.sign([I(TOKEN, u8(3) + u64(5), [M(a, False, True), M(a, False, True), M(me.pubkey(), True, False)])], [me])
@case
def table_missing(s, me):
    """An address lookup table that does not exist"""
    from solders.address_lookup_table_account import AddressLookupTableAccount as L
    return s.sign([I(MEMO, b'x', []), transfer(me.pubkey(), key('b1').pubkey(), 1)], [me], tables=[L(key('table').pubkey(), [key('b1').pubkey()])]), {'never_lands': True}
@case
def program_writable(s, me):
    """The memo program is marked as writable"""
    return s.sign([I(MEMO, b'x', []), I(SYS, u32(2) + u64(0), [M(me.pubkey(), True, True), M(MEMO, False, True)])], [me])
@case
def stake_garbage(s, me):
    """Data that is no instruction of the stake program"""
    return s.sign([I(STAKE, u32(77), [M(me.pubkey(), True, True)])], [me])
@case
def vote_garbage(s, me):
    """Data that is no instruction of the vote program"""
    return s.sign([I(VOTE, u32(77), [M(me.pubkey(), True, True)])], [me])
@case
def loader_garbage(s, me):
    """Data that is no instruction of the loader"""
    return s.sign([I(LOADER, u32(77), [M(me.pubkey(), True, True)])], [me])
@case
def table_garbage(s, me):
    """Data that is no instruction of the lookup table program"""
    return s.sign([I(ALT, u32(77), [M(me.pubkey(), True, True)])], [me])
@case
def not_base64(s, me):
    """Text that is no transaction"""
    return 'AAAA====', {'never_lands': True}
@case
def cut_transaction(s, me):
    """A transaction that ends too early"""
    return base64.b64encode(bytes(s.sign([memo(b'x')], [me]))[:90]).decode(), {'never_lands': True}
@case
def too_long(s, me):
    """More than 1232 bytes"""
    return s.sign([memo(b'x' * 1200)], [me]), {'never_lands': True}


@case
def token_account_alone(s, me):
    """Lamports to a token account, in a transaction that doesn't name the token program"""
    mint, mine = key('token_account_alone mint'), key('token_account_alone mine')
    s.do([
        create(me.pubkey(), mint.pubkey(), 3_000_000, 82, TOKEN),
        I(TOKEN, u8(20) + u8(6) + bytes(me.pubkey()) + b'\0', [M(mint.pubkey(), False, True)]),
        create(me.pubkey(), mine.pubkey(), 3_000_000, 165, TOKEN),
        I(TOKEN, u8(18) + bytes(me.pubkey()), [M(mine.pubkey(), False, True), M(mint.pubkey(), False, False)]),
        I(TOKEN, u8(7) + u64(1000), [M(mint.pubkey(), False, True), M(mine.pubkey(), False, True), M(me.pubkey(), True, False)])
    ], [me, mint, mine])
    return s.sign([transfer(me.pubkey(), mine.pubkey(), 5_000)], [me])


@case
def token_account_named(s, me):
    """The same transfer, plus an empty transfer that names the token program"""
    mint, mine = key('token_account_named mint'), key('token_account_named mine')
    s.do([
        create(me.pubkey(), mint.pubkey(), 3_000_000, 82, TOKEN),
        I(TOKEN, u8(20) + u8(6) + bytes(me.pubkey()) + b'\0', [M(mint.pubkey(), False, True)]),
        create(me.pubkey(), mine.pubkey(), 3_000_000, 165, TOKEN),
        I(TOKEN, u8(18) + bytes(me.pubkey()), [M(mine.pubkey(), False, True), M(mint.pubkey(), False, False)]),
        I(TOKEN, u8(7) + u64(1000), [M(mint.pubkey(), False, True), M(mine.pubkey(), False, True), M(me.pubkey(), True, False)])
    ], [me, mint, mine])
    return s.sign([transfer(me.pubkey(), mine.pubkey(), 5_000), I(SYS, u32(2) + u64(0), [M(me.pubkey(), True, True), M(me.pubkey(), False, True), M(TOKEN, False, False)])], [me])
