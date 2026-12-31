# Loaded by cases.py. Amounts are in base units, with two decimals.
TOKEN_RATES = {'interest_zero': 0, 'interest': 500}
TOKEN_SCANS = {'reads', 'reads_zero', 'future', 'active', *TOKEN_RATES}


def tokens_setup(s, ixs, signers):
    """Check both admission and execution before using the accounts."""
    tx = s.sign(ixs, signers)
    r = rpc(s.name, 'sendTransaction', [enc(tx), {'encoding': 'base64', 'preflightCommitment': 'confirmed'}])
    if r.get('result') != str(tx.signatures[0]):
        raise RuntimeError(f'setup send on {s.name}: {r}')
    status = s.wait(r['result'])
    if not status or status['err'] is not None:
        raise RuntimeError(f'setup status on {s.name}: {status}')
    return status['slot']


def tokens_fee_epochs(data, epoch):
    """Compare both fee schedules relative to the slot that initialized the mint."""
    if isinstance(data, list) and len(data) == 2 and data[1] == 'base64':
        raw = bytearray(base64.b64decode(data[0]))
        if len(raw) == 278 and raw[166:170] == struct.pack('<HH', 1, 108):
            # Two authorities and the withheld amount precede the two 18-byte fees.
            for pos in (242, 260):
                stored = struct.unpack_from('<Q', raw, pos)[0]
                struct.pack_into('<Q', raw, pos, (stored - epoch) % (1 << 64))
            data[0] = base64.b64encode(raw).decode()
    elif isinstance(data, dict) and isinstance(data.get('parsed'), dict):
        info = data['parsed'].get('info') or {}
        for ext in info.get('extensions') or []:
            if ext.get('extension') == 'transferFeeConfig' and isinstance(ext.get('state'), dict):
                for k in ('olderTransferFee', 'newerTransferFee'):
                    fee = ext['state'].get(k)
                    if isinstance(fee, dict) and type(fee.get('epoch')) is int:
                        fee['epoch'] -= epoch


def tokens_observer(reserves, epochs):
    def observe(s, sig, out):
        config = {'encoding': 'jsonParsed', 'commitment': 'confirmed'}
        if sig:
            r = rpc(s.name, 'getTransaction', [sig, {**config, 'maxSupportedTransactionVersion': 0}])
            t = r.get('result')
            if isinstance(t, dict) and 'transaction' in t:
                # Keep missing fields distinct from null, including on failed transactions.
                transaction = t['transaction']
                parsed = {}
                if isinstance(transaction, dict):
                    if 'message' in transaction:
                        parsed['message'] = transaction['message']
                else:
                    parsed['transaction'] = transaction
                if 'meta' in t:
                    meta = t['meta']
                    fields = ('innerInstructions', 'preTokenBalances', 'postTokenBalances')
                    parsed['meta'] = {k: meta[k] for k in fields if k in meta} if isinstance(meta, dict) else meta
                out['parsed'] = parsed
            else:
                out['parsed'] = r

        for a, rent in reserves.items():
            label = str(a)[:12]
            r = rpc(s.name, 'getAccountInfo', [str(a), config])
            v = r.get('result')
            out['parsed ' + label] = v['value'] if v and 'value' in v else r
            for prefix in ('account ', 'parsed '):
                account = out[prefix + label]
                if account and 'lamports' in account:
                    account['aboveRent'] = account.pop('lamports') - rent
                    if a in epochs:
                        tokens_fee_epochs(account.get('data'), epochs[a])
    return observe


def tk_write(a):
    return M(a, False, True)


def tk_read(a):
    return M(a, False, False)


def tk_sign(a):
    return M(a, True, False)


class TokenAccounts:
    def __init__(self, s, me, program, action):
        def new(role):
            return key(f'tokens/{me.pubkey()}/{program}/{role}')

        self.program = program
        self.owner = owner = me.pubkey()
        self.delegate = new('delegate')
        self.refund = new('refund').pubkey()
        self.reserves = {}
        self.epochs = {}
        ixs, signers = [], [me]

        def allocate(role, size):
            k = new(role)
            a = k.pubkey()
            self.reserves[a] = s.rent(size)
            ixs.append(create(owner, a, self.reserves[a], size, program))
            signers.append(k)
            return a

        fee = program == T22 and action in ('mint', 'close_full', 'decimals', 'fee', 'wrong_fee', 'withdraw', 'reads', 'reads_zero')
        frozen = action in ('default_frozen', 'default_thaw')
        permanent = program == T22 and action in ('permanent', 'wrong_mint', 'group')
        scaled = program == T22 and action in ('scaled', 'over', 'future', 'active')
        scans = action in TOKEN_SCANS
        # Extended mints have 165 bytes before the account type, then a four-byte TLV header.
        size = 278 if fee else 171 if frozen else 202 if permanent else 226 if scaled else 82
        if action in TOKEN_RATES:
            size = 222
        if action == 'nontransferable':
            size = 170
        if action == 'group':
            size = 270  # Group pointer and permanent delegate.
        self.mint = mint = allocate('mint', size)
        if action == 'group':
            ixs.append(I(T22, bytes([40, 0]) + bytes(owner) + bytes(mint), [tk_write(mint)]))
        if action == 'nontransferable':
            ixs.append(I(T22, u8(32), [tk_write(mint)]))
        if action in TOKEN_RATES:
            data = bytes([33, 0]) + bytes(owner) + struct.pack('<h', TOKEN_RATES[action])
            ixs.append(I(T22, data, [tk_write(mint)]))
        if permanent:
            ixs.append(I(program, u8(35) + bytes(self.delegate.pubkey()), [tk_write(mint)]))
        if scaled:
            data = bytes([43, 0]) + bytes(owner) + struct.pack('<d', 2.0)
            ixs.append(I(program, data, [tk_write(mint)]))
        if fee:
            # InitializeTransferFeeConfig with both authorities, 250 basis points and a cap of 50.
            data = bytes([26, 0]) + (b'\x01' + bytes(owner)) * 2 + struct.pack('<HQ', 250, 50)
            ixs.append(I(program, data, [tk_write(mint)]))
        if frozen:
            ixs.append(I(program, bytes([28, 0, 2]), [tk_write(mint)]))
        data = bytes([20, 2]) + bytes(owner) + b'\x01' + bytes(owner)
        ixs.append(I(program, data, [tk_write(mint)]))

        if action == 'reuse':
            self.other = allocate('other', 82)
            ixs.append(I(T22, bytes([20, 3]) + bytes(owner) + u8(0), [tk_write(self.other)]))
            self.source_key = new('source')

        def account(role, who, size):
            a = allocate(role, size)
            if action == 'nontransferable':
                ixs.append(I(T22, u8(22), [tk_write(a)]))
            ixs.append(I(program, u8(18) + bytes(who), [tk_write(a), tk_read(mint)]))
            return a

        def prefund(who):
            # ATA will Allocate and Assign, with no rent in its inner instruction data.
            a = P.find_program_address([bytes(who), bytes(program), bytes(mint)], ATA)[0]
            self.reserves[a] = s.rent(182 if fee else 165)
            ixs.append(transfer(owner, a, self.reserves[a]))
            return a

        self.recipient = new('recipient')
        if action == 'mint':
            self.src = prefund(owner)
        else:
            self.src = account('source', owner, 178 if fee else 174 if action == 'nontransferable' else 165)
            if frozen:
                ixs.append(self.freeze(self.src, thaw=True))
            ixs.append(self.issue(owner, 12345))
            if action == 'wrong_fee':
                self.dst = prefund(self.recipient.pubkey())
            elif scans:
                self.scan_size = 178 if fee else 165
                self.dst = account('destination', owner, self.scan_size)
            elif action not in ('wrong_mint', 'close_full', 'close_empty', 'group', 'nontransferable', 'reuse'):
                required = action in ('memo', 'no_memo')
                size = 178 if fee else 171 if required else 165
                self.dst = account('destination', self.recipient.pubkey(), size)
                if action == 'no_memo':
                    signers.append(self.recipient)
                    ixs.append(self.require_memo())
            if action in ('over', 'revoked'):
                ixs.append(self.approve())
            if action == 'withdraw':
                ixs.append(self.pay_fee(26))
        slot = tokens_setup(s, ixs, signers)
        if fee:
            from solders.epoch_schedule import EpochSchedule
            schedule = rpc(s.name, 'getEpochSchedule')['result']
            self.epochs[mint] = EpochSchedule.from_json(json.dumps(schedule)).get_epoch(slot)

    def ata(self, a, who):
        return I(ATA, u8(1), [M(self.owner, True, True), tk_write(a), tk_read(who),
                              tk_read(self.mint), tk_read(SYS), tk_read(self.program)])

    def issue(self, authority, amount):
        return I(self.program, u8(7) + u64(amount), [tk_write(self.mint), tk_write(self.src), tk_sign(authority)])

    def burn(self, amount, signer=None):
        return I(self.program, u8(8) + u64(amount),
                 [tk_write(self.src), tk_write(self.mint), tk_sign(signer or self.owner)])

    def require_memo(self):
        return I(T22, bytes([30, 0]), [tk_write(self.dst), tk_sign(self.recipient.pubkey())])

    def freeze(self, a, thaw=False):
        return I(self.program, u8(11 if thaw else 10), [tk_write(a), tk_read(self.mint), tk_sign(self.owner)])

    def approve(self, account=None):
        return I(self.program, u8(4) + u64(400), [tk_write(account or self.src), tk_read(self.delegate.pubkey()), tk_sign(self.owner)])

    def move(self, amount=301, decimals=2, signer=None):
        return I(self.program, u8(12) + u64(amount) + u8(decimals),
                 [tk_write(self.src), tk_read(self.mint), tk_write(self.dst), tk_sign(signer or self.owner)])

    def pay_fee(self, fee):
        # 1001 * 2.5% rounds up to 26.
        return I(T22, bytes([26, 1]) + u64(1001) + u8(2) + u64(fee),
                 [tk_write(self.src), tk_read(self.mint), tk_write(self.dst), tk_sign(self.owner)])

    def instructions(self, action):
        p, a, owner = self.program, self.src, self.owner
        delegate = self.delegate.pubkey()
        if action == 'mint':
            return [self.ata(a, owner), self.issue(owner, 12345)]
        if action == 'wrong_mint':
            return [self.burn(345), self.issue(delegate, 1)]
        if action in ('close_full', 'close_empty'):
            # One refund address per program keeps the two rent deltas separate.
            close = I(p, u8(9), [tk_write(a), tk_write(self.refund), tk_sign(owner)])
            return [self.burn(345 if action == 'close_full' else 12345), close]
        if action == 'frozen':
            return [self.freeze(a), self.move()]
        if action == 'delegate':
            return [self.freeze(a), self.freeze(a, thaw=True), self.approve(), self.move(signer=delegate)]
        if action == 'over':
            return [self.move(signer=delegate), self.move(100, signer=delegate)]
        if action == 'revoked':
            return [I(p, u8(5), [tk_write(a), tk_sign(owner)]), self.move(signer=delegate)]
        if action == 'permanent':
            # The owner in preTokenBalances should differ from the one in postTokenBalances.
            data = bytes([6, 2, 1]) + bytes(self.recipient.pubkey())
            change = I(p, data, [tk_write(a), tk_sign(owner)])
            return [change, self.move(signer=delegate), self.burn(345, delegate)]
        if action == 'scaled':
            # Effective from Unix time zero on both chains.
            update = I(p, bytes([43, 1]) + struct.pack('<dq', 3.0, 0), [tk_write(self.mint), tk_sign(owner)])
            return [update, self.approve(), self.move()]
        if action == 'decimals':
            return [self.move(), self.move(decimals=3)]
        if action == 'fee':
            return [self.pay_fee(26)]
        if action == 'wrong_fee':
            return [self.ata(self.dst, self.recipient.pubkey()), self.pay_fee(25)]
        if action == 'withdraw':
            return [I(p, bytes([26, 4]), [tk_write(self.mint), tk_write(self.dst)]),
                    I(p, bytes([26, 2]), [tk_write(self.mint), tk_write(a), tk_sign(owner)])]
        if action == 'memo':
            return [self.require_memo(), memo(b'invoice 17'), self.move()]
        if action == 'default_thaw':
            update = I(p, bytes([28, 1, 1]), [tk_write(self.mint), tk_sign(owner)])
            return [update, self.freeze(self.dst, thaw=True), self.move()]
        if action in ('no_memo', 'default_frozen'):
            return [self.move()]
        raise ValueError(action)


def tokens_test(s, me, action, program=None):
    # Run successful operations together. A rejection would stop the second program.
    ixs, signers, reserves, epochs = [], [me], {}, {}
    for p in ([program] if program else [TOKEN, T22]):
        t = TokenAccounts(s, me, p, action)
        reserves.update(t.reserves)
        epochs.update(t.epochs)
        ixs.extend(t.instructions(action))
        if action in ('delegate', 'over', 'revoked', 'wrong_mint', 'permanent'):
            signers.append(t.delegate)
        if action == 'memo':
            signers.append(t.recipient)
    return s.sign(ixs, signers), {'look': list(reserves), 'observe': tokens_observer(reserves, epochs)}


@case
def tokens_mint(s, me):
    """Create both associated accounts and mint 123.45 tokens into each."""
    return tokens_test(s, me, 'mint')


@case
def tokens_frozen(s, me):
    """Freeze the source and try to spend from the Token account."""
    return tokens_test(s, me, 'frozen', TOKEN)


@case
def tokens_22_frozen(s, me):
    """Freeze the source and try to spend from the Token-2022 account."""
    return tokens_test(s, me, 'frozen', T22)


@case
def tokens_close_full(s, me):
    """Burn 3.45 and try to close a Token account that still holds 120 tokens."""
    return tokens_test(s, me, 'close_full', TOKEN)


@case
def tokens_22_close_full(s, me):
    """Burn 3.45 and try to close a Token-2022 account that still holds 120 tokens."""
    return tokens_test(s, me, 'close_full', T22)


@case
def tokens_close_empty(s, me):
    """Burn both balances, close the empty accounts and refund their rent to separate addresses."""
    return tokens_test(s, me, 'close_empty')


@case
def tokens_delegate(s, me):
    """Freeze and thaw both sources, approve four tokens each and let each delegate spend 3.01."""
    return tokens_test(s, me, 'delegate')


@case
def tokens_over(s, me):
    """Spend 3.01 and then 1.00 against a 4.00 Token allowance."""
    return tokens_test(s, me, 'over', TOKEN)


@case
def tokens_22_over(s, me):
    """Spend 301 then 100 against a 400-unit allowance with a display multiplier of two."""
    return tokens_test(s, me, 'over', T22)


@case
def tokens_revoked(s, me):
    """Revoke the Token allowance and try to spend it in the same transaction."""
    return tokens_test(s, me, 'revoked', TOKEN)


@case
def tokens_22_revoked(s, me):
    """Revoke the Token-2022 allowance and try to spend it in the same transaction."""
    return tokens_test(s, me, 'revoked', T22)


@case
def tokens_wrong_mint(s, me):
    """Burn 3.45 and try to mint one base unit with the wrong Token authority."""
    return tokens_test(s, me, 'wrong_mint', TOKEN)


@case
def tokens_22_wrong_mint(s, me):
    """Burn 3.45 and ask the permanent delegate to mint one base unit."""
    return tokens_test(s, me, 'wrong_mint', T22)


@case
def tokens_decimals(s, me):
    """Make a payment and repeat TransferChecked with three decimals for a two-decimal Token mint."""
    return tokens_test(s, me, 'decimals', TOKEN)


@case
def tokens_22_decimals(s, me):
    """Make a payment and repeat TransferChecked with three decimals for a two-decimal Token-2022 mint."""
    return tokens_test(s, me, 'decimals', T22)


@case
def tokens_fee(s, me):
    """Transfer 10.01 tokens with a fee rounded up to 0.26."""
    return tokens_test(s, me, 'fee', T22)


@case
def tokens_wrong_fee(s, me):
    """Create a fee-bearing ATA and quote a fee one base unit below the required fee."""
    return tokens_test(s, me, 'wrong_fee', T22)


@case
def tokens_withdraw(s, me):
    """Harvest the withheld fee to the mint and withdraw it to the source."""
    return tokens_test(s, me, 'withdraw', T22)


@case
def tokens_no_memo(s, me):
    """Pay a recipient that requires a memo without supplying one."""
    return tokens_test(s, me, 'no_memo', T22)


@case
def tokens_memo(s, me):
    """Enable required memos and put a memo immediately before the payment that requires it."""
    return tokens_test(s, me, 'memo', T22)


@case
def tokens_default_frozen(s, me):
    """Pay a new recipient whose mint freezes accounts by default."""
    return tokens_test(s, me, 'default_frozen', T22)


@case
def tokens_default_thaw(s, me):
    """Change the default to initialized, thaw the existing recipient and pay it."""
    return tokens_test(s, me, 'default_thaw', T22)


@case
def tokens_permanent(s, me):
    """Change the source owner and let the permanent delegate transfer and burn without approval."""
    return tokens_test(s, me, 'permanent', T22)


@case
def tokens_scaled(s, me):
    """Change the multiplier to three, approve 400 base units and transfer 301 as the owner."""
    return tokens_test(s, me, 'scaled', T22)


def tk_account(account, rent, epoch=None):
    if not isinstance(account, dict):
        return
    if rent is not None and type(account.get('lamports')) is int:
        account['aboveRent'] = account.pop('lamports') - rent
    data = account.get('data')
    if epoch is not None:
        tokens_fee_epochs(data, epoch)
    if isinstance(data, dict) and isinstance(data.get('parsed'), dict):
        info = data['parsed'].get('info')
        extensions = info.get('extensions') if isinstance(info, dict) else None
        if isinstance(extensions, list):
            extensions.sort(key=lambda e: json.dumps(e, sort_keys=True))


def tk_scans(s, t, out):
    """Preserve wire order separately. Positional replies follow a sorted request."""
    config = {'commitment': 'confirmed'}
    parsed = {**config, 'encoding': 'jsonParsed'}
    mint = str(t.mint)
    rents = {str(a): n for a, n in t.reserves.items()}
    for a in (t.src, t.dst):
        out['getTokenAccountBalance ' + str(a)] = rpc(s.name, 'getTokenAccountBalance', [str(a), config])
    out['getTokenSupply'] = rpc(s.name, 'getTokenSupply', [mint, config])
    addresses = sorted(rents)
    result = out['getMultipleAccounts'] = rpc(s.name, 'getMultipleAccounts', [addresses, parsed])
    values = (result.get('result') or {}).get('value')
    if isinstance(values, list):
        for addr, account in zip(addresses, values):
            tk_account(account, rents[addr], t.epochs.get(t.mint) if addr == mint else None)

    def scan(method, params, suffix=''):
        label = method + suffix
        reply = out[label] = rpc(s.name, method, params)
        rows = reply.get('result')
        if isinstance(rows, dict):
            rows = rows.get('value')
        field = 'address' if method == 'getTokenLargestAccounts' else 'pubkey'
        if isinstance(rows, list) and all(isinstance(r, dict) and isinstance(r.get(field), str) for r in rows):
            out['order ' + label] = [r[field] for r in rows]
            rows.sort(key=lambda r: r[field])
            for row in rows:
                tk_account(row.get('account'), rents.get(row[field]))

    for role, address in [('Owner', t.owner), ('Delegate', t.delegate.pubkey())]:
        for field, value in [('mint', mint), ('programId', str(T22))]:
            scan('getTokenAccountsBy' + role, [str(address), {field: value}, parsed], ' ' + field)
    filters = [{'dataSize': t.scan_size}, {'memcmp': {'offset': 0, 'bytes': mint}}]
    scan('getProgramAccounts', [str(T22), {**parsed, 'filters': filters}])
    scan('getTokenLargestAccounts', [mint, config])


def tk_clock(s):
    clock = rpc(s.name, 'getAccountInfo', [str(CLOCK), {'encoding': 'base64', 'commitment': 'confirmed'}])
    return struct.unpack_from('<q', base64.b64decode(clock['result']['value']['data'][0]), 32)[0]


def tk_interest(s, t, out, rate, first):
    """Use the raw mint as the time origin. Only account reads accrue interest."""
    import math
    account = out['account ' + str(t.mint)[:12]]
    data = account.get('data') if isinstance(account, dict) else None
    if not isinstance(data, list) or len(data) != 2 or data[1] != 'base64':
        return
    raw = bytearray(base64.b64decode(data[0]))
    if len(raw) != 222 or raw[166:170] != struct.pack('<HH', 10, 52):
        return
    start, average, last = struct.unpack_from('<qhq', raw, 202)
    struct.pack_into('<qhq', raw, 202, 0, average, last - start)
    data[0] = base64.b64encode(raw).decode()
    if rate:
        # The mint has no rate updates. Bound every read by two confirmed chain clocks.
        low, high = [math.exp(rate / 10000 * (ts - start) / 31556736) for ts in (first, tk_clock(s))]

    def visit(x):
        if isinstance(x, list):
            for item in x:
                visit(item)
        if not isinstance(x, dict):
            return
        if x.get('extension') == 'interestBearingConfig' and isinstance(x.get('state'), dict):
            for k in ('initializationTimestamp', 'lastUpdateTimestamp'):
                if type(x['state'].get(k)) is int:
                    x['state'][k] -= start
        # Keep the raw amount, precision, nulls, missing keys and wrong types visible.
        # A positive rate can only increase the display between setup and the last read.
        amount = x.get('amount')
        if rate and isinstance(amount, str) and amount.isdecimal() and x.get('decimals') == 2:
            base = int(amount) / 100
            n, text = x.get('uiAmount'), x.get('uiAmountString')
            if (type(n) in (int, float) and isinstance(text, str) and base > 0
                    and round(base * low, 2) <= n <= round(base * high, 2)
                    and n == round(n, 2) and text == f'{n:.2f}'.rstrip('0').rstrip('.')):
                x['uiAmount'], x['uiAmountString'] = '<accrued number>', '<accrued string>'
        for item in x.values():
            visit(item)

    for label, value in out.items():
        if label.startswith(('parsed ', 'get')):
            visit(value)


def tk_simulations(s, tx, t):
    """Both simulations must see the original, still uninitialized ATA."""
    replies = {}
    addresses = list(t.reserves)
    for encoding in ('jsonParsed', 'base64'):
        config = {'encoding': 'base64', 'commitment': 'confirmed', 'innerInstructions': True,
                  'accounts': {'encoding': encoding, 'addresses': list(map(str, addresses))}}
        reply = rpc(s.name, 'simulateTransaction', [enc(tx), config])
        replies['simulate ' + encoding] = reply
        value = (reply.get('result') or {}).get('value')
        if isinstance(value, dict) and isinstance(value.get('accounts'), list):
            for a, account in zip(addresses, value['accounts']):
                tk_account(account, t.reserves[a], t.epochs.get(a))
    return replies


def tk_views(s, me, action):
    # The fee simulation shares the prefunded, uninitialized ATA setup of wrong_fee.
    t = TokenAccounts(s, me, T22, 'wrong_fee' if action == 'simulation' else action)
    m, owner = t.mint, t.owner
    signers = [me]
    if action in TOKEN_SCANS:
        ixs = []
        if action in ('future', 'active'):
            when = 4102444800 if action == 'future' else 0
            data = bytes([43, 1]) + struct.pack('<dq', 3, when)
            ixs.append(I(T22, data, [tk_write(m), tk_sign(owner)]))
        if action == 'reads_zero':
            ixs.append(t.burn(12345))
        elif action != 'reads':
            ixs.append(t.move())
        ixs.extend([t.approve(), t.approve(t.dst)])
    elif action == 'simulation':
        ixs = [t.ata(t.dst, t.recipient.pubkey()), t.pay_fee(26)]
    elif action == 'group':
        ixs = [I(T22, bytes([40, 1]) + bytes(t.recipient.pubkey()), [tk_write(m), tk_sign(owner)])]
    elif action == 'nontransferable':
        ixs = [t.issue(owner, 100)]
    elif action == 'reuse':
        a = t.src
        signers.append(t.source_key)
        ixs = [t.burn(12345), I(T22, u8(9), [tk_write(a), tk_write(owner), tk_sign(owner)]),
               create(owner, a, t.reserves[a], 165, T22),
               I(T22, u8(18) + bytes(t.recipient.pubkey()), [tk_write(a), tk_read(t.other)]),
               I(T22, u8(7) + u64(789), [tk_write(t.other), tk_write(a), tk_sign(owner)])]
    else:
        raise ValueError(action)
    tx = s.sign(ixs, signers)
    simulations = tk_simulations(s, tx, t) if action == 'simulation' else {}

    def observe(side, sig, out):
        first = tk_clock(side) if TOKEN_RATES.get(action) else None
        tokens_observer(t.reserves, t.epochs)(side, sig, out)
        for a in t.reserves:
            tk_account(out['parsed ' + str(a)[:12]], None)
        out.update(simulations)
        if action in TOKEN_SCANS:
            tk_scans(side, t, out)
        if action in TOKEN_RATES:
            tk_interest(side, t, out, TOKEN_RATES[action], first)

    return tx, {'look': list(t.reserves), 'observe': observe}


@case
def tokens_reads(s, me):
    """Read two delegated accounts with the same owner, one funded and one empty."""
    return tk_views(s, me, 'reads')


@case
def tokens_reads_zero(s, me):
    """Repeat the scans after burning the entire supply."""
    return tk_views(s, me, 'reads_zero')


@case
def tokens_future(s, me):
    """Schedule a multiplier of three for 2100 while two remains active."""
    return tk_views(s, me, 'future')


@case
def tokens_active(s, me):
    """Read the same balances with a multiplier of three already active."""
    return tk_views(s, me, 'active')


@case
def tokens_interest_zero(s, me):
    """Read a zero-rate interest-bearing mint and both allowances."""
    return tk_views(s, me, 'interest_zero')


@case
def tokens_interest(s, me):
    """Bound the displayed amounts of a 500 bp mint using the chain clock."""
    return tk_views(s, me, 'interest')


@case
def tokens_simulation(s, me):
    """Simulate ATA creation and a fee transfer with parsed and binary account returns."""
    return tk_views(s, me, 'simulation')


@case
def tokens_group(s, me):
    """Redirect a group pointer on a mint with a permanent delegate."""
    return tk_views(s, me, 'group')


@case
def tokens_nontransferable(s, me):
    """Mint to an immutable account for a non-transferable token."""
    return tk_views(s, me, 'nontransferable')


@case
def tokens_reuse(s, me):
    """Close and recreate one address under another mint, owner and precision."""
    return tk_views(s, me, 'reuse')


@case
def tokens_largest_tie(s, me):
    """Select 19 of 22 tied Token accounts below a single larger balance."""
    payer = me.pubkey()

    def new(role):
        return key(f'tokens/{payer}/{TOKEN}/{role}')

    mint_key = new('mint')
    mint = mint_key.pubkey()
    tokens_setup(s, [
        create(payer, mint, s.rent(82), 82, TOKEN),
        I(TOKEN, bytes([20, 2]) + bytes(payer) + u8(0), [tk_write(mint)]),
    ], [me, mint_key])

    def issue(address):
        return I(TOKEN, u8(7) + u64(100), [tk_write(mint), tk_write(address), tk_sign(payer)])

    accounts = [new(f'account/{i}') for i in range(23)]
    rent = s.rent(165)
    for start in range(0, len(accounts), 4):
        batch = accounts[start:start + 4]
        ixs = []
        for i, account in enumerate(batch, start):
            address = account.pubkey()
            owner = new(f'owner/{i}').pubkey()
            ixs.extend([create(payer, address, rent, 165, TOKEN),
                        I(TOKEN, u8(18) + bytes(owner), [tk_write(address), tk_read(mint)]),
                        issue(address)])
        tokens_setup(s, ixs, [me, *batch])

    # The final MintTo breaks the tie for one account. Agave compares raw Pubkeys.
    leader = accounts[-1].pubkey()
    balances = {a.pubkey(): 100 for a in accounts}
    balances[leader] = 200
    ranked = sorted(balances, key=lambda a: (balances[a], bytes(a)), reverse=True)
    expected = list(map(str, ranked[:20]))

    def observe(side, sig, out):
        method = 'getTokenLargestAccounts'
        reply = rpc(side.name, method, [str(mint), {'commitment': 'confirmed'}])
        rows = reply['result']['value']
        order = [row['address'] for row in rows]
        if len(order) != 20 or len(set(order)) != 20:
            raise AssertionError(f'{side.name} {method}: expected 20 distinct accounts, '
                                 f'got {len(order)} rows with {len(set(order))} addresses')
        if side.name == 'agave':
            for rank, (want, got) in enumerate(zip(expected, order), 1):
                if want != got:
                    raise AssertionError(f'Agave {method} rank {rank}: expected {want}, got {got}')
        if order[0] != str(leader):
            raise AssertionError(f'{side.name} {method}: expected {leader} first, got {order[0]}')
        for row in rows:
            amount = balances.get(P.from_string(row['address']))
            if amount is None or row['amount'] != str(amount):
                raise AssertionError(f'{side.name} {method}: unexpected account or balance {row}')
        out['members ' + method] = sorted(order)
        out['order ' + method] = order

    return s.sign([issue(leader)], [me]), {'observe': observe}
