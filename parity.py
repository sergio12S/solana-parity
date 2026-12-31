#!/usr/bin/env python3
"""Send the same transactions to Agave's solana-test-validator and to Surfpool, and show where the answers differ.

Agave is the reference. Keys are fixed, so every address is the same on both sides. What must differ from run to
run (slots, blockhashes, signatures) is replaced before the comparison. Needs no network.

  parity.py                 run every case
  parity.py NAME ...        run some cases
  parity.py --all           also show what was found before
  parity.py --slow          also run the cases that take minutes
  parity.py --json FILE     also write everything that was compared
"""
import base64, json, os, re, shlex, struct, subprocess, sys, tempfile, time, urllib.request
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from hashlib import sha256
from itertools import combinations_with_replacement
from solders.hash import Hash
from solders.instruction import AccountMeta as M, Instruction as I
from solders.keypair import Keypair
from solders.message import Message, MessageV0, to_bytes_versioned
from solders.pubkey import Pubkey as P
from solders.signature import Signature
from solders.transaction import VersionedTransaction as T

SIDES = {'agave': 18899, 'surfpool': 28899}
PATIENCE = 120  # How many quarters of a second to wait for a transaction.
SYS = P.from_string('11111111111111111111111111111111')
CB = P.from_string('ComputeBudget111111111111111111111111111111')
MEMO = P.from_string('MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr')
TOKEN = P.from_string('TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA')
T22 = P.from_string('TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb')
ATA = P.from_string('ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL')
STAKE = P.from_string('Stake11111111111111111111111111111111111111')
VOTE = P.from_string('Vote111111111111111111111111111111111111111')
ED = P.from_string('Ed25519SigVerify111111111111111111111111111')
SECP = P.from_string('KeccakSecp256k11111111111111111111111111111')
R1 = P.from_string('Secp256r1SigVerify1111111111111111111111111')
ALT = P.from_string('AddressLookupTab1e1111111111111111111111111')
LOADER = P.from_string('BPFLoaderUpgradeab1e11111111111111111111111')
RENT = P.from_string('SysvarRent111111111111111111111111111111111')
RECENT = P.from_string('SysvarRecentB1ockHashes11111111111111111111')
CLOCK = P.from_string('SysvarC1ock11111111111111111111111111111111')
key = lambda name: Keypair.from_seed(sha256(b'parity:' + name.encode()).digest())
u8, u32, u64 = (lambda n: struct.pack('<B', n)), (lambda n: struct.pack('<I', n)), (lambda n: struct.pack('<Q', n))


def rpc(side, method, params=None):
    body = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params or []}).encode()
    req = urllib.request.Request(f'http://127.0.0.1:{SIDES[side]}', body, {'content-type': 'application/json'})
    with urllib.request.urlopen(req, timeout=30) as r:
        out = json.load(r)
    return {'error': out['error']} if 'error' in out else {'result': out.get('result')}


PROGRAMS = [MEMO, TOKEN, T22, ATA, STAKE]


def programs(home):
    """The code of the bundled programs as Surfpool runs it. Agave gets the same, so that logs and compute units can be compared."""
    out = []
    for p in PROGRAMS:
        get = lambda a: (rpc('surfpool', 'getAccountInfo', [str(a), {'encoding': 'base64'}]).get('result') or {}).get('value')
        v = get(p)
        if not v:
            continue
        code = base64.b64decode(v['data'][0])
        if v['owner'] == str(LOADER):
            code = base64.b64decode(get(P.from_bytes(code[4:36]))['data'][0])[45:]
        if code[:4] != b'\x7fELF':
            continue
        file = f'{home}/{p}.so'
        open(file, 'wb').write(code)
        out += ['--bpf-program', str(p), file]
    return out


def start():
    home = tempfile.mkdtemp()

    def run(side, *command):
        log = open(f'{home}/{side}.log', 'w')
        proc = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, cwd=home)
        for _ in range(160):
            try:
                if rpc(side, 'getHealth').get('result') == 'ok' and rpc(side, 'getSlot')['result'] > 2:
                    return proc
            except OSError:
                pass
            if proc.poll() is not None:
                break
            time.sleep(0.25)
        print(open(f'{home}/{side}.log').read()[-3000:])
        proc.kill()
        raise SystemExit(side + ' did not start')

    surfpool = run('surfpool', os.environ.get('SURFPOOL', 'surfpool'), 'start', '--offline', '--no-tui', '--no-studio', '--no-deploy', '-p', '28899', '-w', '28900', '--tpu-quic-port', '0', '--log-level', 'none',
                   *shlex.split(os.environ.get('SURFPOOL_ARGS', '')))
    try:
        agave = run('agave', os.environ.get('AGAVE', 'solana-test-validator'), '-r', '-q', '--ledger', home + '/ledger', '--rpc-port', '18899', '--faucet-port', '19900', '--gossip-port', '18001', '--dynamic-port-range', '18002-18040', '--bind-address', '127.0.0.1', *shlex.split(os.environ.get('AGAVE_ARGS', '')), *programs(home))
    except SystemExit:
        surfpool.kill()
        raise
    return [agave, surfpool]


class Side:
    """One of the two chains, with the helpers a case needs."""

    def __init__(self, name):
        self.name = name

    def rent(self, size):
        return rpc(self.name, 'getMinimumBalanceForRentExemption', [size])['result']

    def blockhash(self):
        return Hash.from_string(rpc(self.name, 'getLatestBlockhash', [{'commitment': 'confirmed'}])['result']['value']['blockhash'])

    def fund(self, who, lamports=10**9):
        sig = rpc(self.name, 'requestAirdrop', [str(who), lamports])['result']
        self.wait(sig)

    def wait(self, sig):
        for _ in range(PATIENCE):
            v = rpc(self.name, 'getSignatureStatuses', [[sig]]).get('result', {}).get('value', [None])[0]
            if v and v.get('confirmationStatus') in ('confirmed', 'finalized'):
                return v
            time.sleep(0.25)
        return None

    def sign(self, ixs, signers, v0=False, blockhash=None, tables=()):
        bh = blockhash or self.blockhash()
        payer = signers[0].pubkey()
        msg = MessageV0.try_compile(payer, ixs, list(tables), bh) if v0 or tables else Message.new_with_blockhash(ixs, payer, bh)
        return T(msg, signers)

    def do(self, ixs, signers, **more):
        """Setup that has to work on both sides."""
        r = rpc(self.name, 'sendTransaction', [enc(self.sign(ixs, signers, **more)), {'encoding': 'base64', 'preflightCommitment': 'confirmed'}])
        if 'error' in r:
            raise RuntimeError(f'setup failed on {self.name}: {r}')
        self.wait(r['result'])


enc = lambda tx: base64.b64encode(bytes(tx)).decode()
transfer = lambda a, b, n: I(SYS, u32(2) + u64(n), [M(a, True, True), M(b, False, True)])
create = lambda a, new, lamports, space, owner: I(SYS, u32(0) + u64(lamports) + u64(space) + bytes(owner), [M(a, True, True), M(new, True, True)])
limit = lambda n: I(CB, u8(2) + u32(n), [])
price = lambda n: I(CB, u8(3) + u64(n), [])
memo = lambda data, *who: I(MEMO, data, [M(w, True, False) for w in who])

CASES = {}


def case(f):
    CASES[f.__name__] = f
    return f


# Every file of cases sees everything above and the helpers of the files before it.
HERE = os.path.dirname(os.path.abspath(__file__))
for file in ['cases.py', *sorted(f for f in os.listdir(HERE) if re.fullmatch(r'cases_\w+\.py', f))]:
    exec(compile(open(os.path.join(HERE, file)).read(), file, 'exec'))


# Run to run values, and two things that say more about the setup than about Surfpool: the size of loaded data
# (the bundled programs lie under another loader here) and the blockhash Surfpool puts in on purpose.
SKIP = ('context', 'slot', 'blockTime', 'lastValidBlockHeight', 'transactionIndex', 'loadedAccountsDataSize', 'replacementBlockhash')


@lru_cache
def rents(side):
    """Surfpool has the rent of mainnet, the test validator an older one. Both become a word."""
    out = {}
    for size in (0, 33, 80, 82, 165, 170, 200):
        n = rpc(side, 'getMinimumBalanceForRentExemption', [size])['result']
        for fees in range(4):
            out[n + 5000 * fees] = f'<rent of {size}>' + (f' + {fees} fees' if fees else '')
    return out


def tidy(x, names, rent):
    """What has to be different is no difference."""
    if isinstance(x, dict):
        x = dict(x)
        # Programs hold different amounts on both sides, so what counts is how a balance changed.
        if isinstance(x.get('preBalances'), list) and isinstance(x.get('postBalances'), list):
            x['balanceChanges'] = [b - a for a, b in zip(x.pop('preBalances'), x.pop('postBalances'))]
        return {k: tidy(v, names, rent) for k, v in x.items() if k not in SKIP}
    if isinstance(x, int) and not isinstance(x, bool) and abs(x) in rent:
        return ('-' if x < 0 else '') + rent[abs(x)]
    if isinstance(x, list):
        return [tidy(v, names, rent) for v in x]
    if isinstance(x, str):
        for a, b in names.items():
            x = x.replace(a, b)
    return x


def ask(side, name):
    s = Side(side)
    payer = key(name)
    s.fund(payer.pubkey())
    tx, opts = CASES[name](s, payer), {}
    if isinstance(tx, tuple):
        tx, opts = tx
    if isinstance(tx, dict) and tx and all(isinstance(one, T) for one in tx.values()):  # Independent transactions with the same options.
        return {label: observe_tx(s, one, opts) for label, one in tx.items()}
    if isinstance(tx, dict):  # A case doing its own time-sensitive RPC sequence.
        return tidy(tx, {}, rents(side))
    return observe_tx(s, tx, opts)


def observe_tx(s, tx, opts):
    side, out = s.name, {}
    raw = enc(tx) if isinstance(tx, T) else tx
    names = {str(tx.message.recent_blockhash): '<blockhash>', str(tx.signatures[0]): '<signature>'} if isinstance(tx, T) else {}
    if not opts.get('no_simulation'):
        out['simulate'] = rpc(side, 'simulateTransaction', [raw, {'encoding': 'base64', 'commitment': 'confirmed', 'sigVerify': opts.get('verify', False), 'replaceRecentBlockhash': opts.get('replace', False), 'innerInstructions': True, **opts.get('simulation', {})}])
    out['preflight'] = rpc(side, 'sendTransaction', [raw, {'encoding': 'base64', 'preflightCommitment': 'confirmed', **opts.get('send_config', {})}])
    if 'error' in out['preflight']:
        # The same transaction once more without the check, to see what the chain itself makes of it.
        out['send'] = rpc(side, 'sendTransaction', [raw, {'encoding': 'base64', 'skipPreflight': True, **opts.get('send_config', {})}])
    sig = str(tx.signatures[0]) if opts.get('check_signature') else (out.get('send') or out['preflight']).get('result')
    if sig:
        status = s.wait(sig) if not opts.get('never_lands') else (time.sleep(4), rpc(side, 'getSignatureStatuses', [[sig]])['result']['value'][0])[1]
        out['landed'] = bool(status)
        if status:
            out['status'] = {k: status.get(k) for k in ('err', 'status')}
            t = rpc(side, 'getTransaction', [sig, {'encoding': 'json', 'commitment': 'confirmed', 'maxSupportedTransactionVersion': 0}])
            out['transaction'] = {'meta': (t.get('result') or {}).get('meta'), 'version': (t.get('result') or {}).get('version')} if 'result' in t else t
    for a in opts.get('look', []):
        v = rpc(side, 'getAccountInfo', [str(a), {'encoding': 'base64', 'commitment': 'confirmed'}])
        account = (v.get('result') or v).get('value') if 'result' in v else v
        if account and 'error' not in account and 'account_view' in opts:
            account = opts['account_view'](a, account)
        out['account ' + str(a)[:12]] = account  # Eight letters are the same for several sysvars.
    if 'observe' in opts:
        opts['observe'](s, sig if out.get('landed') else None, out)
    if 'also' in opts:
        out['also'] = opts['also'](s, tx, out)
    return tidy(out, names, {**rents(side), **opts.get('rent', {})})


@lru_cache
def moves():
    """By how much a number may differ, if it holds the rent of up to three accounts of the usual sizes."""
    step = [Side('surfpool').rent(n) - Side('agave').rent(n) for n in (0, 82, 165, 170, 182, 200)]
    return {sum(some) for n in range(4) for some in combinations_with_replacement([0, *step, *(-x for x in step)], n)}


def unb58(text):
    n = 0
    for c in text:
        n = n * 58 + '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'.index(c)
    return bytes(len(text) - len(text.lstrip('1'))) + n.to_bytes((n.bit_length() + 7) // 8, 'big')


def only_rent(path, a, b):
    """The same, but for numbers that differ by exactly the difference of the two rents."""
    if type(a) is int and type(b) is int:
        return b - a in moves()
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    if path.endswith('].data'):  # CreateAccount: tag, lamports, size, owner
        try:
            a, b = unb58(a), unb58(b)
        except ValueError:
            return False
        return len(a) == len(b) == 52 and a[:4] == b[:4] == bytes(4) and a[12:] == b[12:] and int.from_bytes(b[4:12], 'little') - int.from_bytes(a[4:12], 'little') in moves()
    return re.sub(r'\d+', '#', a) == re.sub(r'\d+', '#', b) and all(int(y) - int(x) in moves() for x, y in zip(re.findall(r'\d+', a), re.findall(r'\d+', b)))


# Reported by others already, so it is left out here.
KNOWN = {
    'costUnits': 'https://github.com/solana-foundation/surfpool/issues/1008',
}


# Found here already. A difference that fits one of these is shown with its number, everything else is NEW.
FOUND = [
    (1, 'an already processed transaction is simulated again', lambda n, p, a, b: n == 'sent_twice' and p.startswith('simulate.')),
    (2, 'broken compute budget instructions are not refused at the door', lambda n, p, a, b: n in ('limit_twice', 'budget_garbage') and p.split('.')[0] in ('landed', 'preflight', 'send', 'simulate')),
    (3, 'a missing lookup table has another error code', lambda n, p, a, b: n in ('table_missing', 'table_use_too_early', 'table_wrong_index', 'table_close_then_use_v0') and p.endswith(('error.code', 'error.message'))),
    (4, 'logs are appended to the error message of a failed preflight', lambda n, p, a, b: p.split('.')[-3:] == ['preflight', 'error', 'message'] and str(b).startswith(str(a) + ': ') and ' log messages:' in str(b)),
    (5, '[] instead of null when nothing was executed', lambda n, p, a, b: a is None and b == [] and p.split('.')[-1] in ('innerInstructions', 'logMessages')),
    (6, 'uiAmount of zero tokens is 0.0 instead of null', lambda n, p, a, b: p.endswith('uiAmount') and a is None and b == 0),
    (7, 'skipPreflight refuses a wrong signature', lambda n, p, a, b: n == 'bad_signature' and p.split('.')[0] in ('landed', 'send')),
    (8, 'a program can be called in the slot of its deployment or upgrade', lambda n, p, a, b: n in ('loader_call_same_slot', 'loader_upgrade_same_slot')),
    (9, 'deploy and call in one transaction is refused as a whole', lambda n, p, a, b: n == 'loader_call_now'),
    (10, 'simulateTransaction ignores the encoding of the requested accounts', lambda n, p, a, b: n == 'tokens_simulation'),
    (11, 'equal balances are ranked by index, not by address', lambda n, p, a, b: n in ('tokens_reads_zero', 'tokens_largest_tie')),
    (12, 'token balances although no token program is named', lambda n, p, a, b: p.endswith(('preTokenBalances', 'postTokenBalances')) and a == [] and bool(b)),
    (13, 'the history of staking never gets an entry', lambda n, p, a, b: n == 'native_sysvar_others' and 'SysvarStakeH' in p),
    (0, 'on purpose: confirmed is final, as on mainnet with Alpenglow', lambda n, p, a, b: n in ('time_too_new', 'time_finalized_transaction', 'time_finalized_status', 'time_finalized_balance', 'time_finalized_slot') and 'A1pengvuM6' not in os.environ.get('SURFPOOL_ARGS', '')),
    (0, 'on purpose: preflight sees one slot more', lambda n, p, a, b: n in ('table_create_confirmed_slot', 'table_close_too_early')),
    (0, 'the test validator has no Fees sysvar, mainnet does', lambda n, p, a, b: n.startswith('native_sysvar') and 'SysvarFees' in p),
    (0, 'only a log line differs', lambda n, p, a, b: n == 'loader_call_closed'),
    (0, 'only the rent differs', lambda n, p, a, b: only_rent(p, a, b)),
    (0, 'deriving an address costs a few units more or less', lambda n, p, a, b: n == 'table_create_wrong_bump' and (p.endswith(('unitsConsumed', 'UnitsConsumed')) or re.sub(r'\d+ of', '# of', str(a)) == re.sub(r'\d+ of', '# of', str(b)))),
    (0, 'only the wording differs', lambda n, p, a, b: n == 'too_long' and p.endswith('message')),
]
number = lambda n, d: next((i for i, _, f in FOUND if f(n, *d)), None)


def diff(a, b, path=''):
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted({*a, *b}):
            yield from diff(a.get(k, '<missing>'), b.get(k, '<missing>'), f'{path}.{k}' if path else k)
    elif isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        for i, (x, y) in enumerate(zip(a, b)):
            yield from diff(x, y, f'{path}[{i}]')
    elif a != b:
        yield path, a, b


def main():
    args = sys.argv[1:]
    file = args.pop(args.index('--json') + 1) if '--json' in args else None
    all_of_it = '--all' in args
    named = [a for a in args if not a.startswith('--')]
    wanted = named or [n for n in CASES if '--slow' in args or not getattr(CASES[n], 'slow', False)]
    if unknown := [n for n in wanted if n not in CASES]:
        raise SystemExit('no such case: ' + ', '.join(unknown))
    procs = start()
    v = rpc('surfpool', 'getVersion')['result']
    print('agave', rpc('agave', 'getVersion')['result']['solana-core'], '| surfpool', v['surfnet-version'], 'with solana', v['solana-core'], flush=True)
    everything, bad, new, seen = {}, 0, 0, set()
    try:
        prepared = {}
        def both(name):
            if name in prepared:
                return prepared[name]
            got = {}
            for side in SIDES:
                try:
                    got[side] = ask(side, name)
                except Exception as e:
                    got[side] = {'broke': f'{type(e).__name__}: {e}'}
            return got

        # Run shared prerequisites once, before even a single named case starts.
        for name in wanted:
            probe = getattr(CASES[name], 'probe', None)
            if probe and probe.__name__ not in prepared:
                prepared[probe.__name__] = both(probe.__name__)
                probe.select(prepared[probe.__name__])

        with ThreadPoolExecutor(int(os.environ.get('AT_ONCE', 8))) as pool:
            for name, got in zip(wanted, pool.map(both, wanted)):
                compared = getattr(CASES[name], 'compare', diff)(got['agave'], got['surfpool'])
                found = [d for d in (compared or ()) if d[0].split('.')[-1] not in KNOWN]
                broke = any('broke' in v for v in got.values())
                fresh = [d for d in found if number(name, d) is None]
                everything[name] = {**got, 'differences': found}
                bad += bool(found)
                new += bool(fresh)
                old = sorted({number(name, d) for d in found} - {None})
                seen.update(old)
                print(('BROKE   ' if broke else 'timing  ' if compared is None else 'NEW     ' if fresh else 'known   ' if found else 'same    ') + name + ' — ' + (CASES[name].__doc__ or '').strip() + (f'  (found before: {", ".join(map(str, old))})' if old else ''), flush=True)
                for side, result in got.items():
                    if 'timing' in result:
                        print(f"    {side}: {result['timing']}", flush=True)
                    elif 'attempts' in result and 'marker' in result:
                        print(f"    {side}: attempts={result['attempts']} marker={result['marker']} err={result['err']}", flush=True)
                for path, a, b in found if all_of_it else fresh:
                    print(f'    {path}\n      agave:    {json.dumps(a, ensure_ascii=False)[:420]}\n      surfpool: {json.dumps(b, ensure_ascii=False)[:420]}', flush=True)
    finally:
        for p in procs:
            p.kill()
    print(f'{len(wanted)} cases, {bad} differ, {new} with something new')
    if not named and (gone := [f'{i} ({text})' for i, text, _ in FOUND if i and i not in seen]):
        print('Not seen any more, maybe repaired: ' + ', '.join(gone))
    if file:
        json.dump(everything, open(file, 'w'), indent=1)


if __name__ == '__main__':
    main()
