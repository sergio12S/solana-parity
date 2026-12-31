from solders import system_program as system








def time_key(me, role):
    return key(f'time/{me.pubkey()}/{role}')


def valid(s, bh, **config):
    return rpc(s.name, 'isBlockhashValid', [str(bh), {'commitment': 'confirmed', **config}])


def status_read(s, tx, history=False, original=None, finality=False):
    r = rpc(s.name, 'getSignatureStatuses', [[str(tx.signatures[0])], {'searchTransactionHistory': history}])
    if 'result' in r:
        for item in r['result']['value']:
            if item:
                if original is not None:
                    item['originalSlot'] = item['slot'] == original
                # Report the same finalization-depth difference only in the dedicated probes.
                if not finality and item.get('confirmationStatus') in ('confirmed', 'finalized'):
                    item['confirmationStatus'] = 'confirmed or better'
                    item.pop('confirmations', None)
                elif item.get('confirmations') is not None:
                    item['confirmations'] = 'count'
    return r


def timed(tx, before=None, after=None, finality=False, **opts):
    def observe(s, tx, out):
        extra = {**(before or {}), 'history': status_read(s, tx, True, finality=finality),
                 **(after(s, tx) if after else {})}
        # Only minContextSlot failures contain an absolute contextSlot outside context.
        for reply in [*out.values(), *extra.values()]:
            data = (reply.get('error') or {}).get('data') if isinstance(reply, dict) else None
            if isinstance(data, dict) and type(data.get('contextSlot')) is int:
                data['contextSlot'] = '<slot>'
        return extra
    return tx, {'also': observe, 'check_signature': True, **opts}


@lru_cache
def expiry_start(side):
    s = Side(side)
    config = {'commitment': 'confirmed'}
    info = rpc(side, 'getLatestBlockhash', [config])['result']['value']
    bh = Hash.from_string(info['blockhash'])
    height = rpc(side, 'getBlockHeight', [config])['result']
    return bh, max(info['lastValidBlockHeight'], height + 150), valid(s, bh)


def expired(s, me, replace):
    # both() runs sides serially. Age both hashes concurrently, including single-case runs.
    for side in SIDES:
        expiry_start(side)
    bh, last, fresh = expiry_start(s.name)
    tx = s.sign([memo(b'expiry')], [me], blockhash=bh)
    deadline = time.monotonic() + 150
    height = None
    while time.monotonic() < deadline:
        height = rpc(s.name, 'getBlockHeight', [{'commitment': 'confirmed'}])['result']
        if height > last:
            break
        time.sleep(.5)
    else:
        raise TimeoutError(f'{s.name} height {height} did not pass {last}')
    # Do not use isBlockhashValid as the loop condition: a wrong answer is evidence.
    fee = rpc(s.name, 'getFeeForMessage', [base64.b64encode(to_bytes_versioned(tx.message)).decode(),
                                           {'commitment': 'confirmed'}])
    return timed(tx, {'fresh': fresh, 'expired': valid(s, bh), 'fee': fee},
                 replace=replace, never_lands=True, send_config={'maxRetries': 2})


@case
def time_expired(s, me):
    """Send a real blockhash after its last valid block height"""
    return expired(s, me, False)
@case
def time_expired_replace(s, me):
    """Replace the expired hash only for simulation and send the original bytes"""
    return expired(s, me, True)


class TimeNonce:
    def __init__(self, s, me):
        self.s, self.me = s, me
        n = time_key(me, 'nonce')
        self.address = n.pubkey()
        self.authority = time_key(me, 'authority')
        init = system.initialize_nonce_account(dict(nonce_pubkey=self.address, authority=self.authority.pubkey()))
        slot = setup_tx(s, s.sign([create(me.pubkey(), self.address, s.rent(80), 80, SYS), init], [me, n]))
        wait_slot(s, slot + 1)
        data = self.read()
        if data[:40] != u32(1) + u32(1) + bytes(self.authority.pubkey()):
            raise ValueError('unexpected nonce version, state or authority')
        self.bh = Hash(data[40:72])

    def read(self):
        v = account(self.s, self.address)
        data = base64.b64decode(v['data'][0])
        if len(data) != 80 or v['owner'] != str(SYS):
            raise ValueError('invalid nonce account')
        return data

    def sign(self, payload, authority=None, first=True):
        a = authority or self.authority
        adv = system.advance_nonce_account(dict(nonce_pubkey=self.address, authorized_pubkey=a.pubkey()))
        ixs = [adv, memo(payload)] if first else [memo(payload), adv]
        return self.s.sign(ixs, [self.me, a], blockhash=self.bh)

    def spend(self):
        tx = self.sign(b'first')
        slot = setup_tx(self.s, tx)
        wait_slot(self.s, slot + 1)
        if self.read()[40:72] == bytes(self.bh):
            raise ValueError('setup did not advance the nonce')
        return tx, slot

    def finish(self, tx, reject=False, original=None):
        prior = self.read()
        def observe(s, tx):
            v = account(s, self.address, observe=True)
            if v and 'data' in v:
                data = base64.b64decode(v.pop('data')[0])
                v.update(state=(data[:40] + data[72:]).hex(), changed=data[40:72] != prior[40:72],
                         matchesOriginal=data[40:72] == bytes(self.bh))
            return {'nonce': v, 'recent': status_read(s, tx, original=original)}
        return timed(tx, {'validAsBlockhash': valid(self.s, self.bh)}, observe, never_lands=reject)


@case
def time_nonce_ok(s, me):
    """A separate nonce authority co-signs a durable transaction"""
    n = TimeNonce(s, me)
    return n.finish(n.sign(b'authorized'))
@case
def time_nonce_wrong(s, me):
    """A different signer presents the current durable nonce"""
    n = TimeNonce(s, me)
    return n.finish(n.sign(b'wrong', time_key(me, 'other')), reject=True)
@case
def time_nonce_spent(s, me):
    """Use a spent nonce with a different message and signature"""
    n = TimeNonce(s, me)
    n.spend()
    return n.finish(n.sign(b'second'), reject=True)
@case
def time_nonce_duplicate(s, me):
    """Resubmit the exact bytes of a confirmed durable transaction"""
    n = TimeNonce(s, me)
    tx, slot = n.spend()
    return n.finish(tx, reject=True, original=slot)
@case
def time_nonce_second(s, me):
    """Put the nonce advance after a memo instead of first"""
    n = TimeNonce(s, me)
    return n.finish(n.sign(b'first memo', first=False), reject=True)
@case
def time_nonce_rotated(s, me):
    """Use the existing nonce with its newly appointed authority"""
    n = TimeNonce(s, me)
    new = time_key(me, 'next')
    change = system.authorize_nonce_account(dict(nonce_pubkey=n.address, authorized_pubkey=n.authority.pubkey(),
                                                 new_authority=new.pubkey()))
    setup_tx(s, s.sign([change], [me, n.authority]))
    return n.finish(n.sign(b'new authority', new))


@case
def time_payment_again(s, me):
    """Repeat a confirmed payment and check the original slot and recipient balance"""
    dest = time_key(me, 'payee').pubkey()
    tx = s.sign([transfer(me.pubkey(), dest, 5_000_000)], [me])
    slot = setup_tx(s, tx)
    def observe(s, tx):
        return {'recent': status_read(s, tx, original=slot),
                'balance': rpc(s.name, 'getBalance', [str(dest), {'commitment': 'confirmed'}])}
    # sent_twice already covers duplicate simulation (NOTES #1).
    return timed(tx, {'first': status_read(s, tx, original=slot)}, observe,
                 no_simulation=True, never_lands=True, send_config={'maxRetries': 0})


def context_case(s, me, future):
    slot = rpc(s.name, 'getSlot', [{'commitment': 'confirmed'}])['result']
    config = {'minContextSlot': 1_000_000_000 if future else slot}
    tx = s.sign([memo(b'context')], [me])
    return timed(tx, {'valid': valid(s, tx.message.recent_blockhash, **config)},
                 simulation=config, send_config=config, never_lands=future)


@case
def time_context_met(s, me):
    """Use a minContextSlot already reached at confirmed commitment"""
    return context_case(s, me, False)
@case
def time_context_future(s, me):
    """Require a distant future slot even on the retry without preflight"""
    return context_case(s, me, True)


def commitment_case(s, me, level, source):
    if level == 'finalized':
        # Ensure even the finalized bank knows the payer.
        wait_slot(s, rpc(s.name, 'getSlot', [{'commitment': 'confirmed'}])['result'], 'finalized')
    info = rpc(s.name, 'getLatestBlockhash', [{'commitment': source}])['result']
    bh = Hash.from_string(info['value']['blockhash'])
    tx = s.sign([memo(b'commitment')], [me], blockhash=bh)
    before = {'valid': valid(s, bh, commitment=level)}
    if source != level:
        root = rpc(s.name, 'getSlot', [{'commitment': level}])['result']
        before['rootReachedHash'] = root >= info['context']['slot']
        before['hashSlotGap'] = slot_gap(info['context']['slot'], root)
    return timed(tx, before, finality=source != level, simulation={'commitment': level}, send_config={'preflightCommitment': level})


@case
def time_processed(s, me):
    """Fetch, simulate and preflight at processed commitment"""
    return commitment_case(s, me, 'processed', 'processed')
@case
def time_finalized(s, me):
    """Fetch, simulate and preflight at finalized commitment"""
    return commitment_case(s, me, 'finalized', 'finalized')
@case
def time_too_new(s, me):
    """Check how much of the confirmed tip the finalized bank sees"""
    return commitment_case(s, me, 'finalized', 'confirmed')


def slot_gap(confirmed, finalized):
    gap = confirmed - finalized
    if gap <= 0:
        return 'caught up'
    if gap <= 4:
        return '1-4 behind'
    if gap <= 15:
        return '5-15 behind'
    return '16+ behind'


def fresh_payment(s, me):
    dest = time_key(me, 'payee').pubkey()
    tx = s.sign([transfer(me.pubkey(), dest, 5_000_000)], [me])
    slot = setup_tx(s, tx)
    return tx, slot, dest


@case
def time_finalized_transaction(s, me):
    """Is a just-confirmed transfer visible to getTransaction at both levels?"""
    tx, slot, _ = fresh_payment(s, me)
    def read(level):
        r = rpc(s.name, 'getTransaction', [str(tx.signatures[0]), {'encoding': 'json', 'commitment': level,
                                                                  'maxSupportedTransactionVersion': 0}])
        if not r.get('result'):
            return r
        t = r['result']
        return {'originalSlot': t['slot'] == slot, 'err': (t.get('meta') or {}).get('err')}
    # A visible transaction while the following root is still behind is
    # different from a transaction already covered by the root.
    return {'finalized': read('finalized'),
            'rootReachedPayment': rpc(s.name, 'getSlot', [{'commitment': 'finalized'}])['result'] >= slot,
            'confirmed': read('confirmed')}


@case
def time_finalized_status(s, me):
    """What commitment does getSignatureStatuses actually report for a fresh transfer?"""
    tx, slot, _ = fresh_payment(s, me)
    # This RPC has no commitment parameter. Compare both sources with the actual root.
    return {'recent': status_read(s, tx, original=slot, finality=True),
            'history': status_read(s, tx, history=True, original=slot, finality=True),
            'rootReachedPayment': rpc(s.name, 'getSlot', [{'commitment': 'finalized'}])['result'] >= slot}


@case
def time_finalized_balance(s, me):
    """Read the new payee at finalized and confirmed, including context relative to payment"""
    _, slot, dest = fresh_payment(s, me)
    def read(level):
        r = rpc(s.name, 'getBalance', [str(dest), {'commitment': level}])
        if 'result' in r:
            r['coversPayment'] = r['result']['context']['slot'] >= slot
        return r
    return {level: read(level) for level in ('finalized', 'confirmed')}


@case
def time_finalized_slot(s, me):
    """Measure the confirmed-to-finalized gap just after a transfer"""
    _, slot, _ = fresh_payment(s, me)
    def read(level):
        return rpc(s.name, 'getSlot', [{'commitment': level}])['result']
    # Bracket the root read to avoid measuring a tick between consecutive RPCs.
    for _ in range(4):
        tip = read('confirmed')
        root = read('finalized')
        if tip == read('confirmed'):
            break
    return {'gap': slot_gap(tip, root), 'confirmedReachedPayment': tip >= slot,
            'rootReachedPayment': root >= slot}


@case
def time_retries_zero(s, me):
    """Send a valid transfer with no retransmissions requested"""
    dest = time_key(me, 'payee').pubkey()
    return timed(s.sign([transfer(me.pubkey(), dest, 5_000_000)], [me]),
                 send_config={'maxRetries': 0}, look=[dest])
@case
def time_retries_three(s, me):
    """Keep maxRetries at three across failed preflight and unchecked submission"""
    dest = time_key(me, 'payee').pubkey()
    return timed(s.sign([transfer(me.pubkey(), dest, 2_000_000_000)], [me]),
                 send_config={'maxRetries': 3}, look=[dest])
