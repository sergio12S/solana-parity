# Loader v3. Program, ProgramData and Buffer have 36, 45 and 37 bytes of metadata.
def setup_tx(s, tx):
    """Require successful execution, including when sendTransaction returned a signature."""
    r = rpc(s.name, 'sendTransaction', [enc(tx), {'encoding': 'base64', 'preflightCommitment': 'confirmed'}])
    if r.get('result') != str(tx.signatures[0]):
        raise RuntimeError(f'setup send on {s.name}: {r}')
    status = s.wait(r['result'])
    if not status or status['err'] is not None:
        raise RuntimeError(f'setup status on {s.name}: {status}')
    return status['slot']


def wait_slot(s, target, commitment='confirmed'):
    deadline = time.monotonic() + 45
    slot = None
    while time.monotonic() < deadline:
        slot = rpc(s.name, 'getSlot', [{'commitment': commitment}])['result']
        if slot >= target:
            return
        time.sleep(.01 if commitment == 'processed' else .15)
    raise TimeoutError(f'{s.name} {commitment} slot {slot}, wanted {target}')


def account(s, address, observe=False):
    r = rpc(s.name, 'getAccountInfo', [str(address), {'encoding': 'base64', 'commitment': 'confirmed'}])
    if 'error' in r:
        if observe:
            return r
        raise RuntimeError(f'getAccountInfo {address}: {r}')
    return r['result']['value']


def loader_elf(marker, version=3):
    """Build a pair of return-data programs for each Agave 4.3.2 ISA."""
    if version not in range(4) or marker not in (b'v1', b'v2'):
        raise ValueError((version, marker))
    # One 8-byte instruction: opcode, src:dst nibbles, signed offset, immediate.
    def ins(op, regs=0, offset=0, imm=0):
        return struct.pack('<BBhI', op, regs, offset, imm)

    ident = b'\x7fELF\x02\x01\x01'.ljust(16, b'\0')
    image = bytearray(64 + 2 * 56)
    sections = [bytes(64)]  # reserved section 0
    names = bytearray(b'\0')

    def add(name, kind, flags, data, link=0, entry=0, info=0, addr=None):
        offset = len(image)
        if addr is None:
            addr = offset if flags else 0
        index = len(names)
        names.extend(name + b'\0')
        sections.append(struct.pack('<IIQQQQIIQQ', index, kind, flags, addr,
                                    offset, len(data), link, info, 8, entry))
        image.extend(data)
        image.extend(bytes(-len(image) % 8))
        return offset

    def segment(kind, flags, offset, size, addr):
        return struct.pack('<IIQQQQQQ', kind, flags, offset, addr, addr, size, size, 8)

    def finish(entry, headers):
        # Include .shstrtab's own name before measuring its size.
        add(b'.shstrtab', 3, 0, names + b'.shstrtab\0')
        image[:64] = struct.pack('<16sHHIQQQIHHHHHH', ident, 3, 247, 1, entry, 64,
                                 len(image), version, 64, 56, 2, 64, len(sections), len(sections)-1)
        image[64:176] = headers
        return bytes(image) + b''.join(sections)

    if version == 3:
        # SIMD-0189: consecutive PT_LOAD segments at 0 (PF_R) and 2^32 (PF_X).
        # Use a nonzero pointer into rodata. SIMD-0178 resolves CALL_IMM with
        # src=0 by Murmur3-32("sol_set_return_data", seed=0), no relocation.
        entry = 1 << 32
        rodata = bytes(8) + marker.ljust(8, b'\0')
        text = (ins(0xb7, 1, imm=8) + ins(0xb7, 2, imm=len(marker)) +
                ins(0x85, imm=0xa226d3eb) + ins(0xb7, 0) + ins(0x95))
        ro = add(b'.rodata', 1, 2, rodata, addr=0)
        code = add(b'.text', 1, 6, text, addr=entry)
        # e_entry determines PC. Also support loaders with section labels enabled.
        add(b'.strtab', 3, 0, b'\0entrypoint\0')
        symbols = bytes(24) + struct.pack('<IBBHQQ', 1, 0x12, 0, 2, entry, len(text))
        add(b'.symtab', 2, 0, symbols, 3, 24, 1)
        return finish(entry, segment(1, 4, ro, len(rodata), 0) +
                      segment(1, 1, code, len(text), entry))

    # V0..V2 use file offsets as addresses and a relocated call. Only V2
    # moves the 32-bit immediate store to the ALU64_STORE instruction class.
    text = (ins(0xbf, 0xa1) + ins(0x07, 1, imm=0xfffffff8) +  # r1 = r10 - 8
            ins(0x87 if version == 2 else 0x62, 1, imm=int.from_bytes(marker, 'little')) +
            ins(0xb7, 2, imm=len(marker)) + ins(0x85, imm=0xffffffff) +
            ins(0xb7, 0) + ins(0x95))
    strings = b'\0sol_set_return_data\0'
    symbols = bytes(24) + struct.pack('<IBBHQQ', 1, 0x10, 0, 0, 0, 0)
    code = len(image)
    reloc = struct.pack('<QQ', code + 4 * 8, (1 << 32) | 10)  # R_BPF_64_32
    add(b'.text', 1, 6, text)                       # 1 PROGBITS, alloc + exec
    st = add(b'.dynstr', 3, 2, strings)              # 2 STRTAB
    sy = add(b'.dynsym', 11, 2, symbols, 2, 24, 1)  # 3 DYNSYM -> 2
    re = add(b'.rel.dyn', 9, 2, reloc, 3, 16, 1)    # 4 REL -> 3, applies to 1
    # DT_STRTAB, STRSZ, SYMTAB, SYMENT, REL, RELSZ, RELENT, NULL.
    tags = [(5, st), (10, len(strings)), (6, sy), (11, 24),
            (17, re), (18, len(reloc)), (19, 16), (0, 0)]
    dynamic = b''.join(struct.pack('<QQ', *pair) for pair in tags)
    dy = add(b'.dynamic', 6, 3, dynamic, 2, 16)     # 5 DYNAMIC -> 2
    return finish(code, segment(1, 5, code, len(text), code) +
                  segment(2, 6, dy, len(dynamic), dy))


LOADER_IMAGES = {v: (loader_elf(b'v1', v), loader_elf(b'v2', v)) for v in range(4)}


def loader_write(buf, authority, offset, data):
    return I(LOADER, u32(1) + u32(offset) + u64(len(data)) + data,
             [M(buf, False, True), M(authority, True, False)])


def fill_buffer(s, me, buf, data, padding):
    setup_tx(s, s.sign([loader_write(buf, me.pubkey(), 0, data)], [me]))
    actual = base64.b64decode(account(s, buf)['data'][0])
    if actual != u32(1) + b'\1' + bytes(me.pubkey()) + data + bytes(padding):
        raise ValueError('buffer readback differs from the bytes written')


def loader_b58(data):
    # Inner System instructions in JSON use base58, including the leading zeroes.
    alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
    n, out = int.from_bytes(data, 'big'), ''
    while n:
        n, digit = divmod(n, 58)
        out = alphabet[digit] + out
    return '1' * (len(data) - len(data.lstrip(b'\0'))) + out


class Loader:
    version = None  # selected once for both sides before starting the worker pool

    def __init__(self, s, me, suffix=''):
        self.suffix = suffix
        self.s, self.me, self.payer = s, me, me.pubkey()
        self.program = self.key('test-program')
        self.p = self.program.pubkey()
        self.pd = P.find_program_address([bytes(self.p)], LOADER)[0]
        self.buf = None
        self.deployed = None

    def key(self, role):
        return key(f'loader/{self.payer}/{role}{self.suffix}')

    def buffer(self, data=None, tail=0):
        b = self.key('first' if self.buf is None else 'second')
        self.buf = b.pubkey()
        self.size = len(data) if data is not None else 8
        # Fixed excess lamports make buffer refunds identical across rent schedules.
        self.funds = 20_000_000
        init = I(LOADER, u32(0), [M(self.buf, False, True), M(self.payer, False, False)])
        setup_tx(self.s, self.s.sign([create(self.payer, self.buf, self.funds, 37+self.size, LOADER), init], [self.me, b]))
        if data is not None:
            fill_buffer(self.s, self.me, self.buf, data[:self.size-tail], tail)
        return self

    def deploy(self):
        return I(LOADER, u32(2) + u64(self.size),
                 [M(self.payer, True, True), M(self.pd, False, True), M(self.p, False, True),
                  M(self.buf, False, True), M(RENT, False, False), M(CLOCK, False, False),
                  M(SYS, False, False), M(self.payer, True, False)])

    def ready(self, live=True, bad=False, tail=0):
        if not bad:
            if self.version is None:
                raise RuntimeError('loader_versions: no common confirmed sBPF deployment')
            self.v1, self.v2 = LOADER_IMAGES[self.version]
        self.buffer(b'not an ELF' if bad else self.v1, tail)
        # Pre-create Program so even a same-transaction call references an existing account.
        ixs = [create(self.payer, self.p, 2_000_000, 36, LOADER)]
        if live:
            ixs.append(self.deploy())
        slot = setup_tx(self.s, self.s.sign(ixs, [self.me, self.program]))
        if live:
            self.deployed = slot
            wait_slot(self.s, slot + 1)
        return self

    def replacement(self):
        return self.buffer(self.v2)

    def call(self):
        return I(self.p, b'parity', [])

    def extend(self, checked=True):
        accounts = [M(self.pd, False, True), M(self.p, False, True)]
        if checked:
            accounts.append(M(self.payer, True, False))
        return I(LOADER, u32(9 if checked else 6) + u32(10240),
                 accounts + [M(SYS, False, False), M(self.payer, True, True)])

    def upgrade(self):
        return I(LOADER, u32(3), [M(self.pd, False, True), M(self.p, False, True),
                 M(self.buf, False, True), M(self.payer, False, True), M(RENT, False, False),
                 M(CLOCK, False, False), M(self.payer, True, False)])

    def close(self, authority):
        return I(LOADER, u32(5), [M(self.pd, False, True), M(self.payer, False, True),
                 M(authority, True, False), M(self.p, False, True)])

    def closed(self):
        slot = setup_tx(self.s, self.s.sign([self.close(self.payer)], [self.me]))
        wait_slot(self.s, slot + 1)
        return self

    def observe(self, s, tx, out):
        result = {}
        # getTransaction uses base58 for unparsed System CPI instruction data.
        # Replace only the entire payload at this location, never a log substring.
        meta = out.get('transaction', {}).get('meta') or {}
        for group in meta.get('innerInstructions') or []:
            for ix in group['instructions']:
                if isinstance(ix.get('data'), str) and ix['data'] in self.system_data:
                    ix['data'] = self.system_data[ix['data']]
        if any(tx.message.account_keys[ix.program_id_index] == self.p for ix in tx.message.instructions):
            result['marker'] = loader_marker(meta, self.p)
            value = out.get('simulate', {}).get('result', {}).get('value')
            result['simulationMarker'] = loader_marker(value, self.p)
        for name, addr in [('program', self.p), ('data', self.pd), ('buffer', self.buf)]:
            v = account(s, addr, observe=True)
            if v and 'data' in v:
                data = base64.b64decode(v.pop('data')[0])
                if name == 'data' and data[:4] == u32(3) and len(data) >= 45:
                    slot = int.from_bytes(data[4:12], 'little')
                    if self.deployed is not None:
                        v['deployment'] = 'same' if slot == self.deployed else 'later' if slot > self.deployed else 'earlier'
                    data = data[:4] + data[12:]
                v['dataSha256'] = sha256(data).hexdigest()
            result[name] = v
        return result

    def finish(self, *ixs, signer=None):
        # Match only exact expected rents, fee-adjusted refunds and System CPI payloads.
        size = 45 + self.size
        rent = self.s.rent(size)
        larger = self.s.rent(size + 10240)
        extra = larger - rent
        amounts = {rent: f'<rent of {size}>', larger: f'<rent of {size+10240}>',
                   extra: '<extension rent>', extra+5000: '<extension rent + fee>',
                   rent-5000: '<close refund - fee>', self.funds-rent-5000: '<buffer - rent - fee>'}
        self.system_data = {
            loader_b58(u32(0)+u64(rent)+u64(size)+bytes(LOADER)): f'<create ProgramData {size} at rent>',
            loader_b58(u32(2)+u64(extra)): '<transfer extension rent>'}
        return self.s.sign(list(ixs), [self.me] + ([signer] if signer else [])), {'also': self.observe, 'rent': amounts}


def probe_deployment(s, me, version, image):
    # A fresh Program and Buffer per candidate. Expected loader rejections are
    # observations, not failed setup. A signature alone does not prove deployment.
    l = Loader(s, me, f'/v{version}').buffer(image)
    create_program = create(l.payer, l.p, 2_000_000, 36, LOADER)
    tx = s.sign([create_program, l.deploy()], [me, l.program])
    sent = rpc(s.name, 'sendTransaction', [enc(tx), {'encoding': 'base64', 'preflightCommitment': 'confirmed'}])
    if 'error' in sent:
        error = sent['error']
        data = error.get('data') or {}
        # Compare the structured error and logs once (NOTES #4).
        if isinstance(data, dict) and data.get('err') is not None:
            return {'deployed': False, 'code': error['code'], 'err': data['err'], 'logs': data.get('logs')}
        return {'deployed': False, 'rpcError': error}
    if sent.get('result') != str(tx.signatures[0]):
        raise RuntimeError('unexpected deployment signature')
    status = s.wait(sent['result'])
    if not status:
        raise TimeoutError('deployment did not confirm')
    if status['err'] is not None:
        return {'deployed': False, 'executionError': status['err']}
    program = account(s, l.p)
    data = account(s, l.pd)
    executable = bool(program and program['executable'])
    matches = bool(data and base64.b64decode(data['data'][0])[45:] == image)
    return {'deployed': executable and matches, 'executable': executable, 'imageMatches': matches}


@case
def loader_versions(s, me):
    """Compare deployment of sBPF v0 through v3 and select the highest common version"""
    results = {}
    for version, (image, _) in LOADER_IMAGES.items():
        try:
            result = probe_deployment(s, me, version, image)
        except Exception as exc:
            result = {'deployed': False, 'setupError': f'{type(exc).__name__}: {exc}'}
        results[f'v{version}'] = result
    return results


def select_loader_version(results):
    accepted = {side: [v for v in LOADER_IMAGES if result.get(f'v{v}', {}).get('deployed')]
                for side, result in results.items()}
    common = [v for v in LOADER_IMAGES if all(v in accepted[side] for side in SIDES)]
    Loader.version = max(common, default=None)
    summary = ', '.join(f'{side} {versions}' for side, versions in accepted.items())
    if Loader.version is None:
        reason = f'no common confirmed sBPF deployment ({summary})'
        for result in results.values():
            result.setdefault('broke', reason)
        print('loader_versions:', reason, flush=True)
        for side, result in results.items():
            for name, detail in result.items():
                if name != 'broke' and not detail['deployed']:
                    print(f'    {side} {name}: {json.dumps(detail)[:600]}', flush=True)
    else:
        print(f'loader_versions: {summary}, selected v{Loader.version}', flush=True)


loader_versions.select = select_loader_version
loader_versions.probe = loader_versions


def loader_case(fn):
    fn.probe = loader_versions
    return case(fn)


@loader_case
def loader_write_end(s, me):
    """Write the last 512 bytes exactly to the buffer boundary and deploy"""
    l = Loader(s, me).ready(live=False, tail=512)
    return l.finish(loader_write(l.buf, l.payer, l.size-512, l.v1[-512:]), l.deploy())
@case
def loader_write_short(s, me):
    """The buffer is one byte too small for the write"""
    l = Loader(s, me).buffer()
    return l.finish(loader_write(l.buf, l.payer, 5, b'abcd'))
@case
def loader_write_wrong(s, me):
    """Another signer tries to write the buffer"""
    l = Loader(s, me).buffer()
    other = l.key('writer')
    return l.finish(loader_write(l.buf, other.pubkey(), 0, b'abcd'), signer=other)
@case
def loader_bad_elf(s, me):
    """Deploy a buffer that contains no ELF"""
    l = Loader(s, me).ready(live=False, bad=True)
    return l.finish(l.deploy())
@loader_case
def loader_call_now(s, me):
    """Deploy and invoke the new program in the same transaction"""
    l = Loader(s, me).ready(live=False)
    return l.finish(l.deploy(), l.call())


def loader_marker(meta, program):
    """Read the executed version, independent of the bytes stored in ProgramData."""
    ret = (meta or {}).get('returnData')
    if not ret:
        return None
    if ret.get('programId') == str(program):
        for marker in ('v1', 'v2'):
            if ret.get('data') == [base64.b64encode(marker.encode()).decode(), 'base64']:
                return marker
    return ret  # unexpected payload or program id


def loader_follow(s, me, upgrade, later):
    # Prepare both signatures before sending. Waiting for confirmation, simulating
    # the call or preflighting against a confirmed bank would miss the open slot.
    l = Loader(s, me).ready(live=upgrade)
    if upgrade:
        l.replacement()
    change = s.sign([l.upgrade() if upgrade else l.deploy()], [me])
    call = s.sign([l.call()], [me], blockhash=change.message.recent_blockhash)
    parent = str(change.signatures[0])
    sent = rpc(s.name, 'sendTransaction', [enc(change), {'encoding': 'base64', 'preflightCommitment': 'confirmed'}])
    if sent.get('result') != parent:
        raise RuntimeError(f'loader setup send: {sent}')
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        first = rpc(s.name, 'getSignatureStatuses', [[parent]])['result']['value'][0]
        if first:
            if first['err'] is not None:
                raise RuntimeError(f'loader setup execution: {first}')
            break
        time.sleep(.01)
    else:
        raise TimeoutError('loader setup did not land')
    if later:
        wait_slot(s, first['slot'] + 1, 'processed')
    sent = rpc(s.name, 'sendTransaction', [enc(call), {'encoding': 'base64', 'skipPreflight': True}])
    confirmed = s.wait(parent)
    if not confirmed or confirmed['err'] is not None:
        raise RuntimeError(f'loader setup confirmation: {confirmed}')
    sig = str(call.signatures[0])
    if sent.get('result') != sig:
        return {'send': sent}
    status = s.wait(sig)
    if not status:
        return {'landed': False}
    delta = status['slot'] - confirmed['slot']
    timing = 'same' if delta == 0 else 'next' if delta == 1 else 'later' if delta > 1 else 'earlier'
    # Status can arrive just ahead of the transaction index.
    config = {'encoding': 'json', 'commitment': 'confirmed', 'maxSupportedTransactionVersion': 0}
    for _ in range(10):
        reply = rpc(s.name, 'getTransaction', [sig, config])
        if 'error' in reply or reply.get('result') is not None:
            break
        time.sleep(.05)
    meta = (reply.get('result') or {}).get('meta')
    return {'landed': True, 'callSlot': timing, 'err': status['err'],
            'marker': loader_marker(meta, l.p), 'transaction': reply.get('error', meta)}


def compare_calls(a, b):
    # Keep both samples in --json. Only compare execution in equivalent windows:
    # at deployment/upgrade, or after the one-slot visibility delay.
    if a.get('landed') and b.get('landed'):
        windows = {a['callSlot'], b['callSlot']}
        if 'same' in windows and windows.intersection({'next', 'later'}):
            return None
        if windows == {'next', 'later'}:
            a, b = dict(a), dict(b)
            del a['callSlot'], b['callSlot']
    return diff(a, b)


def loader_block_pair(s, slot, parent, sig):
    # The confirmed block can trail signature status. Use the same block for
    # both positions and the call's return data, including failed calls.
    config = {'commitment': 'confirmed', 'encoding': 'json', 'transactionDetails': 'full',
              'rewards': False, 'maxSupportedTransactionVersion': 0}
    for _ in range(10):
        reply = rpc(s.name, 'getBlock', [slot, config])
        rows = (reply.get('result') or {}).get('transactions') or []
        positions = {row['transaction']['signatures'][0]: i for i, row in enumerate(rows)}
        if parent in positions and sig in positions:
            i, j = positions[parent], positions[sig]
            meta = rows[j].get('meta')
            if meta is not None:
                return i, j, meta
        time.sleep(.05)
    return None


def loader_same_slot(s, me, upgrade):
    attempts = []
    for attempt in range(1, 11):
        l = Loader(s, me, f'/try{attempt}').ready(live=upgrade)
        if upgrade:
            l.replacement()
        change = s.sign([l.upgrade() if upgrade else l.deploy()], [me])
        call = s.sign([l.call()], [me], blockhash=change.message.recent_blockhash)
        parent, sig = str(change.signatures[0]), str(call.signatures[0])
        config = {'encoding': 'base64', 'skipPreflight': True}
        first, second = [enc(change), config], [enc(call), config]
        sent = rpc(s.name, 'sendTransaction', first)
        invoked = rpc(s.name, 'sendTransaction', second)
        if sent.get('result') != parent or invoked.get('result') != sig:
            raise RuntimeError(f'loader pair submission: {sent}, {invoked}')

        changed, called = s.wait(parent), s.wait(sig)
        record = {'program': str(l.p), 'changeSlot': changed and changed['slot'],
                  'callSlot': called and called['slot'], 'callError': called and called['err']}
        attempts.append(record)
        if changed and changed['err'] is not None:
            raise RuntimeError(f'loader change failed: {changed}')
        if not changed or not called:
            record['reason'] = 'missing confirmation'
            continue
        if changed['slot'] != called['slot']:
            record['reason'] = 'different slots'
            continue
        pair = loader_block_pair(s, changed['slot'], parent, sig)
        if not pair:
            record['reason'] = 'block order or metadata unavailable'
            continue
        i, j, meta = pair
        record.update(changeIndex=i, callIndex=j)
        if i >= j:
            record['reason'] = 'call first'
            continue
        if meta['err'] != called['err']:
            raise RuntimeError(f'call status disagrees with block: {record}, {meta}')
        return {'attempts': attempt, 'samples': attempts, 'callSlot': 'same',
                'err': called['err'], 'marker': loader_marker(meta, l.p), 'transaction': meta}

    reasons = ', '.join(sorted({r['reason'] for r in attempts}))
    return {'attempts': len(attempts), 'samples': attempts,
            'timing': f'no verified change then call in one slot after {len(attempts)} tries ({reasons})'}


def compare_same_slot(a, b):
    if 'timing' in a or 'timing' in b:
        return None

    def execution(result):
        if 'broke' in result:
            return result
        # Different retry counts also change the program id in logs and returnData.
        program = result['samples'][-1]['program']
        return tidy({k: result[k] for k in ('err', 'marker', 'transaction')}, {program: '<program>'}, {})
    return diff(execution(a), execution(b))


@loader_case
def loader_call_same_slot(s, me):
    """Call a new program after deployment in the same block, in a separate transaction"""
    return loader_same_slot(s, me, False)
@loader_case
def loader_upgrade_same_slot(s, me):
    """Call after upgrade in the same block and read the executed version"""
    return loader_same_slot(s, me, True)


loader_call_same_slot.compare = loader_upgrade_same_slot.compare = compare_same_slot


@loader_case
def loader_call_immediate(s, me):
    """Send a separate call as soon as deployment is processed"""
    return loader_follow(s, me, False, False)
@loader_case
def loader_call_later(s, me):
    """Call v1 targeting the slot after deployment"""
    return loader_follow(s, me, False, True)
@loader_case
def loader_upgrade_immediate(s, me):
    """Send a separate call as soon as the upgrade is processed"""
    return loader_follow(s, me, True, False)
@loader_case
def loader_upgrade_later(s, me):
    """Call v2 targeting the slot after upgrade"""
    return loader_follow(s, me, True, True)
@loader_case
def loader_upgrade_now(s, me):
    """Upgrade to v2 and invoke in the same transaction"""
    l = Loader(s, me).ready().replacement()
    return l.finish(l.upgrade(), l.call())


for probe in (loader_call_immediate, loader_call_later, loader_upgrade_immediate, loader_upgrade_later):
    probe.compare = compare_calls


@loader_case
def loader_extend(s, me):
    """Try the checked 10 KiB extension with the upgrade authority"""
    l = Loader(s, me).ready()
    return l.finish(l.extend())
@loader_case
def loader_extend_now(s, me):
    """Extend ProgramData in the very transaction that deployed it"""
    l = Loader(s, me).ready(live=False)
    # The 4.3.2 loader dispatches ExtendProgram (6). Use its supported
    # instruction so the slot check runs even without ExtendProgramChecked.
    return l.finish(l.deploy(), l.extend(checked=False))
@loader_case
def loader_extend_legacy(s, me):
    """Use the original unchecked ExtendProgram instruction"""
    l = Loader(s, me).ready()
    return l.finish(l.extend(checked=False))
@loader_case
def loader_upgrade(s, me):
    """Upgrade v1 to v2 from a fresh buffer"""
    l = Loader(s, me).ready().replacement()
    return l.finish(l.upgrade())
@loader_case
def loader_upgrade_wrong_buffer(s, me):
    """The new buffer has been handed to a different authority"""
    l = Loader(s, me).ready().replacement()
    change = I(LOADER, u32(4), [M(l.buf, False, True), M(l.payer, True, False), M(l.key('owner').pubkey(), False, False)])
    setup_tx(s, s.sign([change], [me]))
    return l.finish(l.upgrade())
@loader_case
def loader_upgrade_frozen(s, me):
    """Try to upgrade after permanently removing the upgrade authority"""
    l = Loader(s, me).ready().replacement()
    freeze = I(LOADER, u32(4), [M(l.pd, False, True), M(l.payer, True, False)])
    setup_tx(s, s.sign([freeze], [me]))
    return l.finish(l.upgrade())
@loader_case
def loader_close(s, me):
    """Close ProgramData and return its lamports to the payer"""
    l = Loader(s, me).ready()
    return l.finish(l.close(l.payer))
@loader_case
def loader_close_wrong(s, me):
    """An unrelated signer tries to close ProgramData"""
    l = Loader(s, me).ready()
    other = l.key('closer')
    return l.finish(l.close(other.pubkey()), signer=other)
@loader_case
def loader_call_closed(s, me):
    """Call a program after its ProgramData was closed"""
    l = Loader(s, me).ready().closed()
    return l.finish(l.call())
@loader_case
def loader_redeploy(s, me):
    """Try to deploy a new buffer at the closed program's original address"""
    l = Loader(s, me).ready().closed().replacement()
    return l.finish(l.deploy())
