# Programs that call programs.
def _cc_mint(s, me, label, token=TOKEN):
    mint = key('calls/' + label)
    init = I(token, u8(20) + u8(2) + bytes(me.pubkey()) + u8(1) + bytes(me.pubkey()),
             [M(mint.pubkey(), False, True)])  # InitializeMint2, 2 decimals
    s.do([create(me.pubkey(), mint.pubkey(), s.rent(82), 82, token), init], [me, mint])
    return mint.pubkey()


def _cc_ata(funder, owner, mint, token=TOKEN):
    a = P.find_program_address([bytes(owner), bytes(token), bytes(mint)], ATA)[0]
    return a, I(ATA, u8(1), [M(funder, True, True), M(a, False, True),
                             M(owner, False, False), M(mint, False, False),
                             M(SYS, False, False), M(token, False, False)])


def _cc_done(s, tx, *look):
    return tx, {'look': list(look)}


@case
def calls_owner22(s, me):
    """Token-2022 ATA for a recipient other than the funding wallet"""
    p = me.pubkey()
    m = _cc_mint(s, me, 'recipient22', T22)
    a, ix = _cc_ata(p, key('calls/recipient').pubkey(), m, T22)
    return _cc_done(s, s.sign([ix], [me]), a)


@case
def calls_prefunded(s, me):
    """An already funded system address takes the allocate and assign path"""
    p = me.pubkey()
    a, ix = _cc_ata(p, p, _cc_mint(s, me, 'prefunded'))
    s.do([transfer(p, a, 5_000_000)], [me])
    return _cc_done(s, s.sign([ix], [me]), a)


@case
def calls_twice(s, me):
    """Two idempotent instructions in one transaction, only the first creates"""
    p = me.pubkey()
    a, ix = _cc_ata(p, p, _cc_mint(s, me, 'twice'))
    return _cc_done(s, s.sign([ix, ix], [me]), a)


@case
def calls_exists(s, me):
    """Idempotent call on an existing ATA, control with no inner group"""
    p = me.pubkey()
    a, ix = _cc_ata(p, p, _cc_mint(s, me, 'exists'))
    s.do([ix], [me])
    return _cc_done(s, s.sign([memo(b'exists'), ix], [me]), a)


@case
def calls_pair(s, me):
    """Legacy and Token-2022 groups at indices 0 and 2, separated by a memo"""
    p = me.pubkey()
    a, ia = _cc_ata(p, p, _cc_mint(s, me, 'pair1'))
    b, ib = _cc_ata(p, p, _cc_mint(s, me, 'pair2', T22), T22)
    return _cc_done(s, s.sign([ia, memo(b'new accounts'), ib], [me]), a, b)


@case
def calls_size(s, me):
    """End with an explicit Token GetAccountDataSize after ATA creation"""
    p = me.pubkey()
    m = _cc_mint(s, me, 'size')
    a, ix = _cc_ata(p, p, m)
    size = I(TOKEN, u8(21), [M(m, False, False)])
    return _cc_done(s, s.sign([ix, size], [me]), a)


@case
def calls_stake_return(s, me):
    """Stake GetMinimumDelegation follows a Token-2022 ATA call"""
    p = me.pubkey()
    a, ix = _cc_ata(p, p, _cc_mint(s, me, 'stake-return', T22), T22)
    return _cc_done(s, s.sign([ix, I(STAKE, u32(13), [])], [me]), a)


@case
def calls_stake_memo(s, me):
    """A final memo follows Stake GetMinimumDelegation and ATA creation"""
    p = me.pubkey()
    a, ix = _cc_ata(p, p, _cc_mint(s, me, 'stake-memo', T22), T22)
    return _cc_done(s, s.sign([ix, I(STAKE, u32(13), []), memo(b'done')], [me]), a)


@case
def calls_stake_init(s, me):
    """Create and initialize an inactive stake account before funding an ATA"""
    p = me.pubkey()
    stake = key('calls/stake')
    a, ix = _cc_ata(p, p, _cc_mint(s, me, 'stake-init'))
    fund = create(p, stake.pubkey(), s.rent(200) + 20_000_000, 200, STAKE)
    init = I(STAKE, u32(0) + bytes(p) * 2 + bytes(48),
             [M(stake.pubkey(), False, True), M(RENT, False, False)])
    return _cc_done(s, s.sign([fund, init, ix], [me, stake]), stake.pubkey(), a)


def _cc_funding(s, me, label, after):
    p = me.pubkey()
    other = key('calls/' + label + '/payer')
    short = _cc_mint(s, me, label + '/short')
    b, ib = _cc_ata(other.pubkey(), p, short)
    s.do([transfer(p, other.pubkey(), s.rent(0))], [me])
    # The signer exists and pays no transaction fee. It can carry an empty
    # system account, but cannot fund a larger token account on either chain.
    if after:
        a, ia = _cc_ata(p, p, _cc_mint(s, me, label + '/ok'))
        tx = s.sign([ia, memo(b'second account'), ib], [me, other])
        return _cc_done(s, tx, a, b)
    return _cc_done(s, s.sign([ib], [me, other]), b)


@case
def calls_short(s, me):
    """Insufficient funds in the system call inside the ATA program"""
    return _cc_funding(s, me, 'one', False)


@case
def calls_short_second(s, me):
    """The second funding call fails after a complete earlier CPI group"""
    return _cc_funding(s, me, 'two', True)


def _cc_recover(s, me, label, frozen):
    p = me.pubkey()
    root = _cc_mint(s, me, label + '/root')
    mint = _cc_mint(s, me, label + '/asset')
    owner, a = _cc_ata(p, p, root)
    dst, b = _cc_ata(p, p, mint)
    nested, c = _cc_ata(p, owner, mint)
    s.do([a, b, c], [me])
    issue = I(TOKEN, u8(7) + u64(423), [M(mint, False, True), M(nested, False, True),
                                       M(p, True, False)])
    setup = [issue]
    if frozen:
        setup.append(I(TOKEN, u8(10), [M(nested, False, True), M(mint, False, False),
                                       M(p, True, False)]))
    s.do(setup, [me])
    recover = I(ATA, u8(2), [M(nested, False, True), M(mint, False, False),
                              M(dst, False, True), M(owner, False, False),
                              M(root, False, False), M(p, True, True), M(TOKEN, False, False)])
    return _cc_done(s, s.sign([recover], [me]), nested, dst)


@case
def calls_recover(s, me):
    """RecoverNested transfers 4.23 units and closes the nested ATA"""
    return _cc_recover(s, me, 'recover', False)


@case
def calls_frozen(s, me):
    """RecoverNested on a frozen balance stops in Token TransferChecked"""
    return _cc_recover(s, me, 'frozen', True)
