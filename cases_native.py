# Loaded by cases.py. Every address that can change belongs to one case.
N_STAKE_SIZE, N_VOTE_SIZE = 200, 3762
N_SOL = 1_000_000_000
N_HISTORY = P.from_string('SysvarStakeHistory1111111111111111111111111')
N_CONFIG = P.from_string('StakeConfig11111111111111111111111111111111')
N_SCHEDULE = P.from_string('SysvarEpochSchedu1e111111111111111111111111')


def native_key(me, role):
    return key(f'native/{me.pubkey()}/{role}')


def native_setup(s, ixs, signers):
    """Check execution as well as admission of every setup transaction."""
    tx = s.sign(ixs, signers)
    r = rpc(s.name, 'sendTransaction', [enc(tx), {'encoding': 'base64', 'preflightCommitment': 'confirmed'}])
    if r.get('result') != str(tx.signatures[0]):
        raise RuntimeError(f'setup send on {s.name}: {r}')
    status = s.wait(r['result'])
    if not status or status['err'] is not None:
        raise RuntimeError(f'setup status on {s.name}: {status}')


def n_read(a):
    return M(a, False, False)


def n_write(a):
    return M(a, False, True)


def n_sign(k):
    return M(k.pubkey(), True, False)


def n_vote_init(me, signed=True, clock=CLOCK):
    vote = native_key(me, 'vote').pubkey()
    node = native_key(me, 'node').pubkey()
    voter = native_key(me, 'voter').pubkey()
    withdrawer = native_key(me, 'withdrawer').pubkey()
    data = u32(0) + bytes(node) + bytes(voter) + bytes(withdrawer) + u8(8)
    return I(VOTE, data, [n_write(vote), n_read(RENT), n_read(clock), M(node, signed, False)])


def n_vote(s, me, measure=False, signed=True, clock=CLOCK):
    vote = native_key(me, 'vote')
    # Keep the measured CreateAccount and its balance changes identical on both sides.
    rent = s.rent(N_VOTE_SIZE)
    amount = 50_000_000 if measure else rent + 100_000
    if amount < rent:
        raise ValueError('vote account funding below rent')
    ixs = [create(me.pubkey(), vote.pubkey(), amount, N_VOTE_SIZE, VOTE),
           n_vote_init(me, signed, clock)]
    signers = [me, vote] + ([native_key(me, 'node')] if signed else [])
    if measure:
        return s.sign(ixs, signers), {'look': [vote.pubkey()]}
    native_setup(s, ixs, signers)
    return vote.pubkey()


def n_vote_action(s, me, tag, data, wrong=False):
    vote = n_vote(s, me)
    auth = native_key(me, 'voter' if wrong else 'withdrawer')
    # Authorize takes Clock, Withdraw takes a recipient, UpdateCommission takes neither.
    accounts = {1: [n_read(CLOCK)], 3: [n_write(me.pubkey())], 5: []}
    ix = I(VOTE, u32(tag) + data, [n_write(vote), *accounts[tag], n_sign(auth)])
    return s.sign([ix], [me, auth]), n_vote_look(s, vote)


def n_vote_look(s, vote):
    rent = s.rent(N_VOTE_SIZE)

    def view(a, v):
        v = dict(v)
        v['aboveRent'] = v.pop('lamports') - rent
        return v
    return {'look': [vote], 'account_view': view}


@case
def native_vote_init(s, me):
    """Create a vote account with a separate node signer, voter and withdrawer."""
    return n_vote(s, me, measure=True)


@case
def native_vote_twice(s, me):
    """Initialize the same vote account again with the node signing both times."""
    vote = n_vote(s, me)
    return s.sign([n_vote_init(me)], [me, native_key(me, 'node')]), n_vote_look(s, vote)


@case
def native_vote_authorize(s, me):
    """Let the withdrawer appoint a new withdrawer."""
    return n_vote_action(s, me, 1, bytes(native_key(me, 'next').pubkey()) + u32(1))


@case
def native_vote_wrong_authority(s, me):
    """Let the voter try to replace the withdrawer."""
    return n_vote_action(s, me, 1, bytes(native_key(me, 'next').pubkey()) + u32(1), wrong=True)


@case
def native_vote_commission(s, me):
    """Lower the vote commission from eight percent to three."""
    return n_vote_action(s, me, 5, u8(3))


@case
def native_vote_withdraw(s, me):
    """Withdraw the entire surplus above vote account rent."""
    return n_vote_action(s, me, 3, u64(100_000))


@case
def native_vote_wrong_withdraw(s, me):
    """Have the voter sign a withdrawal in place of the withdrawer."""
    return n_vote_action(s, me, 3, u64(100_000), wrong=True)


@case
def native_vote_below_rent(s, me):
    """Leave the vote account one lamport short of rent."""
    return n_vote_action(s, me, 3, u64(100_001))


@case
def native_vote_no_node(s, me):
    """Pass the right node identity without its signature."""
    return n_vote(s, me, measure=True, signed=False)


def n_stake_init(me, stake):
    # Authorized followed by a default Lockup (timestamp, epoch, custodian).
    data = u32(0) + bytes(me.pubkey()) + bytes(native_key(me, 'withdrawer').pubkey()) + bytes(48)
    return I(STAKE, data, [n_write(stake), n_read(RENT)])


def n_stake(s, me, surplus=0, role='stake', measure=False):
    stake = native_key(me, role)
    ixs = [create(me.pubkey(), stake.pubkey(), s.rent(N_STAKE_SIZE) + surplus, N_STAKE_SIZE, STAKE),
           n_stake_init(me, stake.pubkey())]
    if measure:
        return s.sign(ixs, [me, stake]), n_stake_look(s, stake.pubkey())
    native_setup(s, ixs, [me, stake])
    return stake.pubkey()


def n_stake_look(s, *addresses):
    rent = s.rent(N_STAKE_SIZE)

    def view(a, v):
        # The reserve inside the data is a constant of the stake program, 2282880 on both sides, whatever the rent is.
        v = dict(v)
        v['aboveRent'] = v.pop('lamports') - rent
        return v
    return {'look': addresses, 'account_view': view}


def n_delegate(s, me, amount=N_SOL, measure=False):
    vote = n_vote(s, me)
    # The runner funds one SOL, which cannot cover delegation plus rent and fees.
    s.fund(me.pubkey(), 3 * N_SOL)
    stake = n_stake(s, me, amount)
    ix = I(STAKE, u32(2), [n_write(stake), n_read(vote), n_read(CLOCK),
                           n_read(N_HISTORY), n_read(N_CONFIG), n_sign(me)])
    if measure:
        return s.sign([ix], [me]), n_stake_look(s, stake)
    native_setup(s, [ix], [me])
    return stake


def n_split(s, me, amount):
    stake = n_delegate(s, me, 2 * N_SOL)
    dest = native_key(me, 'dest')
    native_setup(s, [create(me.pubkey(), dest.pubkey(), s.rent(N_STAKE_SIZE), N_STAKE_SIZE, STAKE)], [me, dest])
    ix = I(STAKE, u32(3) + u64(amount), [n_write(stake), n_write(dest.pubkey()), n_sign(me)])
    return s.sign([ix], [me]), n_stake_look(s, stake, dest.pubkey())


def n_withdraw(s, me, delegated=False, deactivate=False, wrong=False):
    stake = n_delegate(s, me) if delegated else n_stake(s, me, 100_000)
    auth = me if wrong else native_key(me, 'withdrawer')
    ixs = []
    if deactivate:
        ixs.append(I(STAKE, u32(5), [n_write(stake), n_read(CLOCK), n_sign(me)]))
    ixs.append(I(STAKE, u32(4) + u64(100_000),
                 [n_write(stake), n_write(me.pubkey()), n_read(CLOCK), n_read(N_HISTORY), n_sign(auth)]))
    return s.sign(ixs, [me] if wrong else [me, auth]), n_stake_look(s, stake)


@case
def native_stake_init(s, me):
    """Create and initialize a stake account at its rent minimum."""
    return n_stake(s, me, measure=True)


@case
def native_stake_delegate(s, me):
    """Delegate one SOL to a newly initialized vote account."""
    return n_delegate(s, me, measure=True)


@case
def native_stake_below_minimum(s, me):
    """Delegate one lamport less than one SOL after reserving rent."""
    return n_delegate(s, me, N_SOL - 1, measure=True)


@case
def native_stake_split(s, me):
    """Split two delegated SOL evenly with rent already paid at the destination."""
    return n_split(s, me, N_SOL)


@case
def native_stake_small_split(s, me):
    """Split one lamport less than the minimum into a rent funded account."""
    return n_split(s, me, N_SOL - 1)


@case
def native_stake_early(s, me):
    """Withdraw principal while the entire delegation is activating."""
    return n_withdraw(s, me, delegated=True)


@case
def native_stake_deactivate(s, me):
    """Deactivate in the activation epoch and withdraw in the next instruction."""
    return n_withdraw(s, me, delegated=True, deactivate=True)


@case
def native_stake_withdraw(s, me):
    """Withdraw the surplus of a stake account that was never delegated."""
    return n_withdraw(s, me)


@case
def native_stake_wrong_authority(s, me):
    """Ask the staker alone to withdraw from an undelegated account."""
    return n_withdraw(s, me, wrong=True)


@case
def native_stake_merge(s, me):
    """Merge two inactive stake accounts with matching authorities and lockups."""
    dest = n_stake(s, me)
    source = n_stake(s, me, role='source')
    ix = I(STAKE, u32(7), [n_write(dest), n_write(source), n_read(CLOCK), n_read(N_HISTORY), n_sign(me)])
    return s.sign([ix], [me]), n_stake_look(s, dest, source)


@case
def native_sysvar_read(s, me):
    """Read Clock, Rent and EpochSchedule as accounts after a harmless memo."""
    def view(a, v):
        data = base64.b64decode(v['data'][0])
        out = {'owner': v['owner'], 'executable': v['executable'], 'length': len(data)}
        if a == CLOCK and len(data) == 40:
            # All five fields are slots, epochs or times.
            return out
        if a == RENT and len(data) == 17:
            rate, threshold, burn = struct.unpack('<QdB', data)
            out['burnPercent'] = burn
            # Check the account against its own RPC tariff at two sizes.
            for size in (0, N_STAKE_SIZE):
                delta = int((128 + size) * rate * threshold) - s.rent(size)
                out[f'rentDelta{size}'] = delta
            return out
        return {**out, 'data': data.hex()}
    return s.sign([memo(b'sysvars')], [me]), {'look': [CLOCK, RENT, N_SCHEDULE], 'account_view': view}


def n_parsed(s, a):
    """What jsonParsed makes of an account"""
    v = (rpc(s.name, 'getAccountInfo', [str(a), {'encoding': 'jsonParsed', 'commitment': 'confirmed'}]).get('result') or {}).get('value')
    return v and v['data']


@case
def native_stake_parsed(s, me):
    """Read a delegated stake account and its vote account as jsonParsed."""
    tx, opts = n_delegate(s, me, measure=True)
    stake, vote = opts['look'][0], native_key(me, 'vote').pubkey()

    def view(a, v):
        return {'parsed': n_parsed(s, a), 'minimum': rpc(s.name, 'getStakeMinimumDelegation').get('result', {}).get('value')}
    return tx, {'look': [stake, vote], 'account_view': view}


N_SYSVARS = {name: P.from_string(a) for name, a in {
    'history': 'SysvarStakeHistory1111111111111111111111111', 'hashes': 'SysvarS1otHashes111111111111111111111111111',
    'slots': 'SysvarS1otHistory11111111111111111111111111', 'recent': 'SysvarRecentB1ockHashes11111111111111111111',
    'rewards': 'SysvarEpochRewards1111111111111111111111111', 'restart': 'SysvarLastRestartS1ot1111111111111111111111',
    'fees': 'SysvarFees111111111111111111111111111111111', 'instructions': 'Sysvar1nstructions1111111111111111111111111'}.items()}


@case
def native_sysvar_others(s, me):
    """Read the eight sysvars that native_sysvar_read leaves out: is it there, whose is it, how long is it, and the number in the two that hold just one."""
    def view(a, v):
        out = {k: v[k] for k in ('owner', 'executable', 'space')}
        if a in (N_SYSVARS['fees'], N_SYSVARS['restart']):
            out['number'] = struct.unpack('<Q', base64.b64decode(v['data'][0]))[0]
        return out
    return s.sign([memo(b'sysvars')], [me]), {'look': [*N_SYSVARS.values()], 'account_view': view}


@case
def native_sysvar_parsed(s, me):
    """The same sysvars and Clock, Rent and EpochSchedule as jsonParsed: which fields there are."""
    def view(a, v):
        d = n_parsed(s, a)
        if not isinstance(d, dict):
            return 'not parsed'
        info = d['parsed'].get('info')
        info = info[0] if isinstance(info, list) and info else info
        return {'program': d['program'], 'type': d['parsed'].get('type'), 'fields': sorted(info) if isinstance(info, dict) else type(info).__name__}
    return s.sign([memo(b'sysvars')], [me]), {'look': [CLOCK, RENT, N_SCHEDULE, *N_SYSVARS.values()], 'account_view': view}


@case
def native_sysvar_content(s, me):
    """Clock, SlotHashes, SlotHistory and RecentBlockhashes against what RPC says about slot, epoch, time and blockhash."""
    def near(n, most):
        return 'near' if abs(n) <= most else 'behind' if n < 0 else 'ahead'

    def view(a, v):
        data = base64.b64decode(v['data'][0])
        slot = rpc(s.name, 'getSlot', [{'commitment': 'confirmed'}])['result']
        if a == CLOCK:
            at, _, epoch, leader, now = struct.unpack('<QqQQq', data)
            info = rpc(s.name, 'getEpochInfo', [{'commitment': 'confirmed'}])['result']
            return {'slot': near(at - slot, 4), 'epoch': epoch - info['epoch'], 'leader schedule': leader - epoch, 'time': near(now - time.time(), 15)}
        if a == N_SYSVARS['hashes']:
            count = struct.unpack_from('<Q', data)[0]
            heads = [struct.unpack_from('<Q', data, 8 + 40 * i)[0] for i in range(count)]
            return {'newest': near(heads[0] - slot, 4), 'newest first': heads == sorted(heads, reverse=True), 'none twice': len({*heads}) == count, 'more than one': count > 1}
        if a == N_SYSVARS['slots']:
            return {'next slot': near(struct.unpack_from('<Q', data, len(data) - 8)[0] - slot, 5)}
        count = struct.unpack_from('<Q', data)[0]
        first = str(Hash(data[8:40])) if count else None
        ok = [rpc(s.name, 'isBlockhashValid', [first, {'commitment': c}])['result']['value'] for c in ('processed', 'confirmed')] if first else None
        return {'more than one': count > 1, 'newest is valid': ok, 'fee': struct.unpack_from('<Q', data, 40)[0] if count else None}
    return s.sign([memo(b'sysvars')], [me]), {'look': [CLOCK, N_SYSVARS['hashes'], N_SYSVARS['slots'], N_SYSVARS['recent']], 'account_view': view}


@case
def native_sysvar_wrong_clock(s, me):
    """Give vote initialization EpochSchedule in the Clock position."""
    return n_vote(s, me, measure=True, clock=N_SCHEDULE)


@case
def native_sysvar_transfer(s, me):
    """Request a writable Clock account as the recipient of a transfer above rent."""
    return s.sign([transfer(me.pubkey(), CLOCK, 5_000_000)], [me])


# Fixed OpenSSL test vectors for b'parity native'. k1 uses Keccak-256 and
# a recovered Ethereum address, r1 uses SHA-256 and a compressed public key.
N_MESSAGE = b'parity native'
N_K1_ADDRESS = bytes.fromhex('9d6e6ba8e88e4982c9f65dab5f97e44d0601a524')
N_K1_SIG = bytes.fromhex('d03e8f8971e6c47e833f28516acd91d2f642ab4e7c0976dd528537f51037b406'
                         '47446727e037c3430e85def66cf835440c2cb713d30fabf1a2660cc153015cc4'
                         '00')  # recovery id
N_R1_KEY = bytes.fromhex('03fa42f0fe386f1deacebbbd584fdcd8fd37faf1eea4e654248d0b10ec7d17c2b1')
N_R1_SIG = bytes.fromhex('006f64dbe9f6f7d55be3cff231044d515448bdc1d7d4654571f5a8473a4e6704'
                         '63d158dcac920d593c40b6bf718b0f9c4f5f0eaa06b643801fdb857326b9d939')


def n_verify_ixs(program, public, signature, change):
    k1 = program == SECP
    if change == 'empty':
        return [I(program, bytes(1 if k1 else 2), [])]

    external = change in ('memo', 'index')
    # The two memos have the same size. Even the wrong index gives an in-bounds read.
    ixs = [memo(N_MESSAGE), memo(b'Parity native')] if external else []
    here = len(ixs) if k1 else 0xffff
    key_at = 12 if k1 else 16
    sig_at = key_at + len(public)
    msg_at = sig_at + len(signature)
    payload = bytearray(public + signature + (b'' if external else N_MESSAGE))
    count = 1
    if change == 'signature':
        payload[len(public) + 63] ^= 1
    elif change == 'message':
        payload[-1] ^= 1
    elif change == 'key':
        # Keep the encoded public keys valid by changing the sign bit.
        if program == ED:
            payload[31] ^= 0x80
        else:
            payload[0] ^= 1
    elif change == 'offset':
        msg_at += 1
    elif change == 'count':
        count = 12
    elif change == 'zero':
        count = 0
    msg_index = (1 if change == 'index' else 0) if external else here
    offsets = struct.pack('<HBHBHHB' if k1 else '<7H', sig_at, here, key_at, here,
                          0 if external else msg_at, len(N_MESSAGE), msg_index)
    header = u8(count) if k1 else u8(count) + b'\0'
    return ixs + [I(program, header + offsets + payload, [])]


def n_verify(s, me, change):
    # Use one off-chain vector so the control and each mutation differ in one field.
    ed = Keypair.from_seed(bytes(range(32)))
    vectors = [('ed25519', ED, bytes(ed.pubkey()), bytes(ed.sign_message(N_MESSAGE))),
               ('secp256k1', SECP, N_K1_ADDRESS, N_K1_SIG),
               ('secp256r1', R1, N_R1_KEY, N_R1_SIG)]
    # Failure stops execution, so give each precompile its own transaction.
    return {label: s.sign(n_verify_ixs(program, public, sig, change), [me])
            for label, program, public, sig in vectors}, {'verify': True}


@case
def native_verify_ok(s, me):
    """Verify one inline signature with each of the three precompiles."""
    return n_verify(s, me, 'ok')


@case
def native_verify_signature(s, me):
    """Flip one bit of the signature and leave all offsets intact."""
    return n_verify(s, me, 'signature')


@case
def native_verify_message(s, me):
    """Flip one bit of the signed message."""
    return n_verify(s, me, 'message')


@case
def native_verify_key(s, me):
    """Change only the public key or the expected Ethereum address."""
    return n_verify(s, me, 'key')


@case
def native_verify_offset(s, me):
    """Move the message one byte past the last valid start offset."""
    return n_verify(s, me, 'offset')


@case
def native_verify_count(s, me):
    """Claim twelve signatures with room for just one complete record."""
    return n_verify(s, me, 'count')


@case
def native_verify_zero(s, me):
    """Set the count to zero while leaving a complete record in place."""
    return n_verify(s, me, 'zero')


@case
def native_verify_empty(s, me):
    """Give each precompile a zero count and no records or payload."""
    return n_verify(s, me, 'empty')


@case
def native_verify_memo(s, me):
    """Verify a signature over the bytes of the first memo instruction."""
    return n_verify(s, me, 'memo')


@case
def native_verify_index(s, me):
    """Point only the message index at the second memo of equal length."""
    return n_verify(s, me, 'index')
