#!/usr/bin/env python3
"""Invent transactions, send them to both chains, and make every new difference as small as it gets.

  ./fuzz.sh SEED              1000 transactions, then the shrinking, ten minutes at most
  ./fuzz.sh SEED --count N --minutes M
  ./fuzz.sh SEED --forget 2,5     act as if numbers 2 and 5 of NOTES.md were not known

A transaction is plain data: a list of instructions with roles for accounts ('mine', 'mint', 'friend'), so the same
description can be run, made smaller and printed as a case. What is printed is the code that ran.

How it chooses: most transactions start from instructions that work, in an order that makes sense, and then one or
two things are broken. That way they reach the programs instead of failing at the door. Of six candidates it takes
the one with the combinations tried least so far. A transaction that got an answer not seen before is kept and
changed further. The choice looks only at simulations, in the order of the numbers, so a seed always gives the same
transactions.
"""
import argparse, copy, itertools, json, math, os, random, re, sys, time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import parity
from parity import P, T, SIDES, Side, enc, key, rpc

AT_ONCE = int(os.environ.get('AT_ONCE', 16))
BATCH = 40
parity.PATIENCE = 40  # Ten seconds. Some of these never land.

# name: (program, accounts, data, arguments that work). s = signer, w = writable.
OPS = {
    'transfer': ('SYS', 'me:sw friend:w', 'u32(2) + u64({lamports})', {'lamports': 5000}),
    'transfer_back': ('SYS', 'friend:sw me:w', 'u32(2) + u64({lamports})', {'lamports': 5000}),
    'create_mint': ('SYS', 'me:sw fresh:sw', 'u32(0) + u64({lamports}) + u64({space}) + bytes({owner})', {'lamports': ['rent', 82, 0], 'space': 82, 'owner': 'TOKEN'}),
    'create_account': ('SYS', 'me:sw fresh2:sw', 'u32(0) + u64({lamports}) + u64({space}) + bytes({owner})', {'lamports': ['rent', 165, 0], 'space': 165, 'owner': 'TOKEN'}),
    'allocate': ('SYS', 'fresh:sw', 'u32(8) + u64({space})', {'space': 82}),
    'assign': ('SYS', 'fresh:sw', 'u32(1) + bytes({owner})', {'owner': 'TOKEN'}),
    'init_mint': ('TOKEN', 'fresh:w', "u8(20) + u8({decimals}) + bytes({owner}) + b'\\0'", {'decimals': 6, 'owner': 'me'}),
    'init_account': ('TOKEN', 'fresh2:w mint:', 'u8(18) + bytes({owner})', {'owner': 'me'}),
    'init_account_old': ('TOKEN', 'fresh2:w mint: me: RENT:', 'u8(1)', {}),
    'move': ('TOKEN', 'mine:w yours:w me:s', 'u8(3) + u64({tokens})', {'tokens': 5}),
    'move_checked': ('TOKEN', 'mine:w mint: yours:w me:s', 'u8(12) + u64({tokens}) + u8({decimals})', {'tokens': 5, 'decimals': 6}),
    'approve': ('TOKEN', 'mine:w friend: me:s', 'u8(4) + u64({tokens})', {'tokens': 7}),
    'spend': ('TOKEN', 'mine:w yours:w friend:s', 'u8(3) + u64({tokens})', {'tokens': 5}),
    'revoke': ('TOKEN', 'mine:w me:s', 'u8(5)', {}),
    'set_authority': ('TOKEN', 'mine:w me:s', "u8(6) + u8({authority}) + b'\\1' + bytes({owner})", {'authority': 2, 'owner': 'friend'}),
    'mint_to': ('TOKEN', 'mint:w yours:w me:s', 'u8(7) + u64({tokens})', {'tokens': 5}),
    'mint_to_checked': ('TOKEN', 'mint:w yours:w me:s', 'u8(14) + u64({tokens}) + u8({decimals})', {'tokens': 5, 'decimals': 6}),
    'burn': ('TOKEN', 'mine:w mint:w me:s', 'u8(8) + u64({tokens})', {'tokens': 5}),
    'close': ('TOKEN', 'yours:w friend:w friend:s', 'u8(9)', {}),
    'freeze': ('TOKEN', 'mine:w mint: me:s', 'u8(10)', {}),
    'thaw': ('TOKEN', 'mine:w mint: me:s', 'u8(11)', {}),
    'sync_native': ('TOKEN', 'mine:w', 'u8(17)', {}),
    'account_size': ('TOKEN', 'mint:', 'u8(21)', {}),
    'amount_to_text': ('TOKEN', 'mint:', 'u8(23) + u64({tokens})', {'tokens': 1000}),
    'text_to_amount': ('TOKEN', 'mint:', 'u8(24) + {number}', {'number': "b'1.5'"}),
    'limit': ('CB', '', 'u8(2) + u32({units})', {'units': 100_000}),
    'price': ('CB', '', 'u8(3) + u64({price})', {'price': 1000}),
    'heap': ('CB', '', 'u8(1) + u32({heap})', {'heap': 65536}),
    'data_limit': ('CB', '', 'u8(4) + u32({loaded})', {'loaded': 1_000_000}),
    'memo': ('MEMO', 'me:s', '{text}', {'text': "b'hi'"}),
}
# Orders that make sense. Everything else also stands alone.
RECIPES = [['create_mint', 'init_mint'], ['create_account', 'init_account'], ['create_account', 'init_account_old'], ['allocate', 'assign'], ['create_mint', 'transfer'],
           ['approve', 'spend'], ['approve', 'revoke', 'spend'], ['freeze', 'move'], ['freeze', 'thaw', 'move'], ['set_authority', 'spend'], ['mint_to', 'close'], ['move', 'burn']] + [[o] for o in OPS]
# Amounts to try. Rent differs between the two chains, so a fixed amount is never between both minimums, and
# ['rent', 165, -1] is one lamport less than what that side asks for 165 bytes.
VALUES = {
    'lamports': [0, 1, 10, 3_000_000, 9_999_990, 10_000_000, 999_990_000, 10**9, 2**63, 2**64 - 1, ['rent', 0, 0], ['rent', 0, -1], ['rent', 82, 0], ['rent', 165, 0], ['rent', 165, -1]],
    'space': [0, 1, 81, 82, 165, 10240, 10485760, 10485761, 2**64 - 1],
    'owner': ['me', 'friend', 'mint', 'SYS', 'TOKEN', 'T22', 'MEMO'],
    'tokens': [0, 1, 999, 1000, 1001, 2**63, 2**64 - 1],
    'decimals': [0, 5, 6, 9, 255],
    'authority': [0, 1, 2, 3, 4, 255],
    'number': ["b''", "b'.'", "b'1'", "b'0.0000001'", "b'-1'", "b'1e3'", "b'99999999999999999999'", "b'\\xff'"],
    'units': [0, 1, 150, 300, 5000, 1_400_000, 1_400_001, 2**32 - 1],
    'price': [0, 1, 999_999, 10**9, 2**64 - 1],
    'heap': [0, 1024, 32768, 33792, 40000, 262144, 263168, 2**32 - 1],
    'loaded': [0, 1, 1000, 200_000, 64 * 1024 * 1024, 64 * 1024 * 1024 + 1, 2**32 - 1],
    'text': ["b''", "'grüße'.encode()", "b'\\xff\\xfe'", "b'\\0'", "b'two\\nlines'", "b'x' * 400"],
}
KEYS = ['friend', 'mint', 'mine', 'yours', 'stray', 'fresh', 'fresh2']  # Accounts of a case that have a key.
FIXED = ['SYS', 'TOKEN', 'MEMO', 'RENT', 'CLOCK']
FLAGS = ['v0', 'again', 'bad_signature', 'verify', 'replace']


def instruction(op):
    """An instruction that works, if what comes before it fits"""
    program, accounts, _, args = OPS[op]
    return {'op': op, 'program': program, 'accounts': [[a.split(':')[0], 's' in a.split(':')[1], 'w' in a.split(':')[1]] for a in accounts.split()], 'args': copy.deepcopy(args), 'cut': 0, 'tail': 0}


# ---- a description becomes code

where = lambda role: role if role in FIXED + ['CB', 'T22'] else f'{role}.pubkey()'
used = lambda tx: [r for r in KEYS if re.search(rf"'{r}'", repr(tx))]


def value(name, v):
    if isinstance(v, list):
        return f's.rent({v[1]})' + (f' {"+-"[v[2] < 0]} {abs(v[2])}' if v[2] else '')
    return where(v) if name == 'owner' else v if isinstance(v, str) else f'{v:_}'


def code(ix):
    data = OPS[ix['op']][2].format(**{k: value(k, v) for k, v in ix['args'].items()})
    if ix['cut']:
        data = f'({data})[:-{ix["cut"]}]'
    if ix['tail']:
        data += f" + bytes({ix['tail']})"
    return f'I({where(ix["program"])}, {data}, [{", ".join(f"M({where(r)}, {s}, {w})" for r, s, w in ix["accounts"])}])'


def setup(tx, payer='me'):
    """What has to exist before: instructions and who signs. Two transactions at most."""
    roles, out = used(tx), []
    if {'mine', 'yours'} & {*roles} and 'mint' not in roles:
        roles.append('mint')
    mint = lambda name, boss: [f"create({payer}.pubkey(), {name}.pubkey(), 3_000_000, 82, TOKEN)", f"I(TOKEN, u8(20) + u8(6) + bytes({boss}.pubkey()) + b'\\1' + bytes({boss}.pubkey()), [M({name}.pubkey(), False, True)])"]
    account = lambda name, of, boss: [f'create({payer}.pubkey(), {name}.pubkey(), 3_000_000, 165, TOKEN)', f'I(TOKEN, u8(18) + bytes({boss}.pubkey()), [M({name}.pubkey(), False, True), M({of}.pubkey(), False, False)])']
    first = [f'transfer({payer}.pubkey(), friend.pubkey(), 10_000_000)'] if 'friend' in roles or 'yours' in roles else []
    if 'mint' in roles:
        first += mint('mint', 'me')
    if 'mine' in roles:
        first += account('mine', 'mint', 'me') + ['I(TOKEN, u8(7) + u64(1000), [M(mint.pubkey(), False, True), M(mine.pubkey(), False, True), M(me.pubkey(), True, False)])']
    if 'yours' in roles:
        first += account('yours', 'mint', 'friend')
    if first:
        who = [r for r in ('mint', 'mine', 'yours') if r in roles]
        out.append((first, [payer, *who] + (['me'] if payer != 'me' and 'mine' in roles else [])))
    if 'stray' in roles:
        out.append((mint('stray_mint', 'me') + account('stray', 'stray_mint', 'me'), [payer, 'stray_mint', 'stray']))
    return out


def names(tx):
    """The keys a case needs: a token account brings its mint and its owner"""
    roles = used(tx)
    more = [('mint', {'mine', 'yours'}), ('friend', {'yours'}), ('stray_mint', {'stray'})]
    return roles + [r for r, why in more if r not in roles and why & {*roles}]


def source(tx, name, about='', with_setup=True, look=True):
    """The case for cases.py. This text is what runs."""
    out = ['@case', f'def {name}(s, me):', f'    """{about or name}"""']
    if names(tx):
        out.append(f"    {', '.join(names(tx))} = " + (f"(key('{name} ' + n) for n in {' '.join(names(tx))!r}.split())" if len(names(tx)) > 1 else f"key('{name} {names(tx)[0]}')"))
    for ixs, who in setup(tx) if with_setup else []:
        out.append('    s.do([\n        ' + ',\n        '.join(ixs) + f"\n    ], [{', '.join(who)}])")
    who = ['me'] + sorted({r for ix in tx['ixs'] for r, s, _ in ix['accounts'] if s and r in KEYS})
    out.append('    t = s.sign([\n        ' + ',\n        '.join(code(ix) for ix in tx['ixs']) + f'\n    ], [{", ".join(who)}]' + (', v0=True' if tx.get('v0') else '') + ')')
    if tx.get('bad_signature'):
        out.append('    t = T.populate(t.message, [*t.signatures[:-1], Signature(bytes(t.signatures[-1])[::-1])])')
    if tx.get('again'):
        out += ["    r = rpc(s.name, 'sendTransaction', [enc(t), {'encoding': 'base64', 'skipPreflight': True}])", "    if 'result' in r:", "        s.wait(r['result'])"]
    opts = [f"'{o}': True" for o in ('verify', 'replace') if tx.get(o)]
    if look and used(tx):
        opts.append("'look': [" + ', '.join(where(r) for r in used(tx)) + ']')
    out.append('    return t' + (f", {{{', '.join(opts)}}}" if opts else ''))
    return '\n'.join(out) + '\n'


# ---- choosing

def oddities(tx):
    """How a description differs from instructions that work"""
    out = [f for f in FLAGS if tx.get(f)]
    for ix in tx['ixs']:
        was = instruction(ix['op'])
        out += [f'{ix["op"]}.{k}' for k in ('program', 'cut', 'tail') if ix[k] != was[k]] + [f'{ix["op"]}.{k}={v}' for k, v in ix['args'].items() if v != was['args'][k]]
        if len(ix['accounts']) != len(was['accounts']):
            out.append(f'{ix["op"]}.count')
        out += [f'{ix["op"]}.{i}' + ('' if a[0] == b[0] else '=' + a[0]) + ('' if a[1] == b[1] else ' signer') + ('' if a[2] == b[2] else ' writable') for i, (a, b) in enumerate(zip(ix['accounts'], was['accounts'])) if a != b]
    return out


def disturb(r, tx):
    """Break one thing"""
    ix = r.choice(tx['ixs'])
    kind = r.choices(['value', 'role', 'signer', 'writable', 'drop', 'extra', 'cut', 'tail', 'program', 'twice', 'swap', 'flag'], [30, 16, 8, 6, 5, 3, 4, 4, 3, 8, 5, 8])[0]
    if kind == 'value' and ix['args']:
        k = r.choice(sorted(ix['args']))
        ix['args'][k] = copy.deepcopy(r.choice([v for v in VALUES[k] if v != ix['args'][k]]))
    elif kind in ('role', 'signer', 'writable', 'drop') and ix['accounts']:
        a = r.choice(ix['accounts'])
        if kind == 'role':
            a[0] = r.choice([x for x in ['me'] + KEYS + FIXED if x != a[0]])
        elif kind == 'signer' and a[0] in KEYS:
            a[1] = not a[1]
        elif kind == 'signer':
            a[1] = a[0] == 'me' and not a[1]
        elif kind == 'writable':
            a[2] = not a[2]
        else:
            ix['accounts'].remove(a)
        if a[0] in FIXED:
            a[1] = False  # Nobody can sign for these.
    elif kind == 'extra':
        ix['accounts'].append([r.choice(['me'] + KEYS + FIXED), False, r.random() < .5])
    elif kind == 'cut':
        ix['cut'] = r.choice([1, 2, 4])
    elif kind == 'tail':
        ix['tail'] = r.choice([1, 8])
    elif kind == 'program':
        ix['program'] = r.choice([p for p in ('SYS', 'TOKEN', 'T22', 'MEMO', 'CB', 'friend', 'fresh') if p != ix['program']])
    elif kind == 'twice':
        tx['ixs'].insert(r.randrange(len(tx['ixs']) + 1), copy.deepcopy(ix))
    elif kind == 'swap':
        r.shuffle(tx['ixs'])
    else:
        f = r.choice(FLAGS)
        tx[f] = not tx.get(f)


def fits(tx):
    """Can it be written down as a transaction of at most 1232 bytes?"""
    try:
        return 0 < len(tx['ixs']) < 9 and len(bytes(make({**tx, 'again': False}, 'size', Paper(), with_setup=False)[0])) <= 1232
    except (ValueError, OverflowError):
        return False


class Paper(Side):
    """A side without a chain, to measure a transaction"""
    def __init__(self): self.name = 'paper'
    def rent(self, size): return 10**6
    def blockhash(self): return parity.Hash.default()


def candidate(r, kept):
    if kept and r.random() < .4:
        tx = copy.deepcopy(r.choice(kept))
        for _ in range(r.choice([1, 1, 2])):
            disturb(r, tx)
    else:
        tx = {'ixs': [instruction(o) for _ in range(r.choice([1, 1, 2, 2, 3])) for o in r.choice(RECIPES)]}
        for o in ('limit', 'price', 'heap', 'data_limit'):
            if r.random() < .08:
                tx['ixs'].insert(0, instruction(o))
        for _ in range(r.choice([0, 1, 1, 1, 2, 2])):
            disturb(r, tx)
    return tx


def marks(tx):
    """What a transaction would try: each oddity, and which instruction follows which"""
    ops = [ix['op'] for ix in tx['ixs']]
    return oddities(tx) + [f'{a}>{b}' for a, b in zip(['', *ops], ops)]


class Choice:
    def __init__(self, seed):
        self.r, self.kept, self.tried, self.answers, self.made = random.Random(seed), [], Counter(), set(), set()

    def next(self):
        best = None
        for _ in range(6):
            tx = candidate(self.r, self.kept)
            while json.dumps(tx) in self.made or not fits(tx):
                tx = candidate(self.r, self.kept)
            m = marks(tx)
            score = math.fsum(1 / (1 + self.tried[x]) for x in m) / len(m)  # sum() of Python before 3.12 breaks ties differently
            if best is None or score > best[0]:
                best = score, tx, m
        self.tried.update(best[2])
        self.made.add(json.dumps(best[1]))
        return best[1]

    def learn(self, tx, got):
        answer = json.dumps([[got[s].get('simulate', {}).get('error', {}).get('code'), plain(err(got[s])), [plain(l) for l in logs(got[s])]] for s in SIDES])
        if answer not in self.answers:
            self.answers.add(answer)
            self.kept.append(tx)


# ---- running

simulated = lambda side: (side.get('simulate', {}).get('result') or {}).get('value') or {}
err = lambda side: simulated(side).get('err')
logs = lambda side: simulated(side).get('logs') or []


def make(tx, name, s, **more):
    space = dict(vars(parity), case=lambda f: f)
    exec(source(tx, name, **more), space)
    out = space[name](s, key(name))
    return out if isinstance(out, tuple) else (out, {})


BANK = key('fuzz bank')


def prepare(side, todo):
    """The accounts of a whole batch, paid by one bank. Every transaction has its own, so none disturbs another."""
    s, sent = Side(side), {}
    bh = s.blockhash()
    for name, tx in todo:
        space = dict(vars(parity), s=s, me=key(name), bank=BANK, **{r: key(f'{name} {r}') for r in KEYS + ['stray_mint']})
        for ixs, who in setup(tx, 'bank'):
            t = s.sign([eval(i, space) for i in ixs], [space[w] for w in who], blockhash=bh)
            sent[str(t.signatures[0])] = t
    for turn in range(200):
        if turn % 40 == 0:
            for t in sent.values():
                rpc(side, 'sendTransaction', [enc(t), {'encoding': 'base64', 'skipPreflight': True}])
        sigs = list(sent)
        for i in range(0, len(sigs), 200):
            for sig, v in zip(sigs[i:i + 200], rpc(side, 'getSignatureStatuses', [sigs[i:i + 200]])['result']['value']):
                if v and v['err']:
                    raise RuntimeError(f'setup failed on {side}: {v["err"]}')
                if v and v['confirmationStatus'] != 'processed':
                    del sent[sig]
        if not sent:
            return
        time.sleep(.2)
    raise RuntimeError(f'setup did not land on {side}')


def run(pool, todo, alone=False):
    """[(name, tx)] to what both sides said. alone: the printed case with its own setup."""
    if not alone:
        list(pool.map(lambda side: prepare(side, todo), SIDES))
    for name, tx in todo:
        parity.CASES[name] = lambda s, me, name=name, tx=tx: make(tx, name, s, with_setup=alone)

    def one(job):
        for turn in range(2):
            try:
                return parity.ask(*job)
            except Exception as e:
                out = {'broke': f'{type(e).__name__}: {e}'}
                if alone or isinstance(e, KeyError):
                    break
        return out
    jobs = [(side, name) for name, _ in todo for side in SIDES]
    said = dict(zip(jobs, pool.map(one, jobs)))
    return [{side: said[side, name] for side in SIDES} for name, _ in todo]


# ---- what is known

def rent_apart(tx, a, b):
    """The same, but for the rent this transaction pays: numbers differ by exactly the difference of the two rents."""
    paid = [v for ix in tx['ixs'] for v in ix['args'].values() if isinstance(v, list)]
    sizes = Counter(v[1] for v in paid)
    if not sizes or type(a) is not type(b) or not isinstance(a, (int, str)) or isinstance(a, bool):
        return False
    step = {n: rent('surfpool', n) - rent('agave', n) for n in sizes}
    fine = {sum(c * step[n] for c, n in zip(cs, sizes)) for cs in itertools.product(*(range(-k, k + 1) for k in sizes.values()))}
    if isinstance(a, int):
        return b - a in fine
    # The memo program prints the bytes it can't read, and the rent can be among them. It then stops at another byte.
    for _, size, more in paid:
        a, b = (v.replace(str([*parity.u64(rent(side, size) + more)])[1:-1], 'rent') for side, v in (('agave', a), ('surfpool', b)))
    a, b = (re.sub(r'(invalid utf-8 sequence of) \d+ bytes from index \d+', r'\1', v) for v in (a, b))
    x, y = (re.findall(r'\d+', v) for v in (a, b))
    return re.sub(r'\d+', '#', a) == re.sub(r'\d+', '#', b) and all(int(q) - int(p) in fine for p, q in zip(x, y))


rent = parity.lru_cache(None)(lambda side, size: Side(side).rent(size))


def refused(got):
    """Number 2: Agave does not take the transaction (-32602), Surfpool names the same reason but as a failed simulation.
    If the signature is wrong as well, Surfpool names that in preflight, and the reason only in a simulation that doesn't check signatures."""
    a, b = (got[s].get('preflight', {}).get('error') or {} for s in ('agave', 'surfpool'))
    text = lambda e, start: str(e.get('message')).split('\n')[0].removeprefix(start)
    if a.get('code') != -32602 or b.get('code') != -32002:
        return False
    if (b.get('data') or {}).get('err') == 'SignatureFailure':
        said = str(err(got['surfpool']))
        return any(words in str(a['message']) and (name in said or said == 'SignatureFailure') for words, name in (('duplicate instruction', 'DuplicateInstruction'), ('invalid instruction data', 'InvalidInstructionData')))
    return text(a, 'invalid transaction: ') == text(b, 'Transaction simulation failed: ')


# The rules of parity.py that go by the name of a case, written so that they look at the answers instead.
RULES = [
    (1, lambda tx, p, a, b, got: p.startswith('simulate.result.value.') and err(got['agave']) == 'AlreadyProcessed' and err(got['surfpool']) != 'AlreadyProcessed'),
    (2, lambda tx, p, a, b, got: p.split('.')[0] in ('landed', 'preflight', 'send', 'simulate') and refused(got)),
    (7, lambda tx, p, a, b, got: p.split('.')[0] in ('landed', 'send') and 'result' in got['agave'].get('send', {}) and 'signature verification' in str(got['surfpool'].get('send', {}).get('error'))),
    (0, lambda tx, p, a, b, got: rent_apart(tx, a, b)),
]


def differences(tx, got, forget=()):
    """[(number or None, path, agave, surfpool)]"""
    out = []
    for d in parity.diff(got['agave'], got['surfpool']):
        if d[0].split('.')[-1] in parity.KNOWN:
            continue
        fits = [n for n, _, f in parity.FOUND if f('', *d)] + [n for n, f in RULES if f(tx, *d, got)]
        out.append((next((n for n in fits if n not in forget), None), *d))
    return out


def plain(x):
    """A text without what changes from one transaction to the next"""
    x = x if isinstance(x, str) else re.sub(r'(InstructionError": \[|DuplicateInstruction": |_index": )\d+', r'\1#', json.dumps(x))
    x = re.sub(r'[1-9A-HJ-NP-Za-km-z]{32,}', '@', x)
    return x if '"' in x else re.sub(r'\d+', '#', x)


def kind(path, a, b):
    """Two differences are the same if the place and the kind of answer are the same"""
    if isinstance(a, list) and isinstance(b, list):
        i = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
        a, b = (v[i] if i < len(v) else '<end>' for v in (a, b))

    if isinstance(a, str) and isinstance(b, str) and a and b.startswith(a):
        a, b = 'a text', 'the same text and then ' + plain(b[len(a):])[:20]

    def shape(v):
        if isinstance(v, dict):
            return plain(v['err']) if v.get('err') else ' '.join(sorted(v))
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            return '#' if v else '0'
        return plain(v).split('\n')[0][:160]
    return re.sub(r'\[\d+\]', '[]', re.sub(r'^account \w+', 'account', path)), shape(a), shape(b)


kinds = lambda tx, got, forget: [] if any('broke' in v for v in got.values()) else list(dict.fromkeys(kind(*d[1:]) for d in differences(tx, got, forget) if d[0] is None))


# ---- making it smaller

def cost(tx):
    return len(tx['ixs']), len(oddities(tx)), sum(len(ix['accounts']) for ix in tx['ixs']), sum(len(json.dumps(ix['args'])) for ix in tx['ixs'])


def smaller(tx):
    """Every way to make it a bit simpler, the big steps first"""
    def but(change):
        new = copy.deepcopy(tx)
        change(new)
        return new
    out = [but(lambda n: n['ixs'].pop(i)) for i in reversed(range(len(tx['ixs']))) if len(tx['ixs']) > 1]
    out += [but(lambda n: n.pop(f)) for f in FLAGS if tx.get(f)]
    for i, ix in enumerate(tx['ixs']):
        was = instruction(ix['op'])
        out.append(but(lambda n: n['ixs'].__setitem__(i, was)))
        out += [but(lambda n: n['ixs'][i].__setitem__(k, was[k])) for k in ('program', 'cut', 'tail', 'accounts')]
        out += [but(lambda n: n['ixs'][i]['accounts'].__setitem__(j, was['accounts'][j])) for j in range(min(len(was['accounts']), len(ix['accounts'])))]
        out += [but(lambda n: n['ixs'][i]['args'].__setitem__(k, v)) for k in ix['args'] for v in (was['args'][k], *[v for v in VALUES[k] if v in (0, 1)])]
        out += [but(lambda n: n['ixs'][i]['accounts'].pop(j)) for j in reversed(range(len(ix['accounts'])))]
    return [n for n in out if cost(n) < cost(tx) and fits(n)]


def shrink(pool, name, tx, target, forget, until):
    steps, tried = [], set()
    again = True
    while again and time.time() < until:
        again = False
        todo = [n for n in smaller(tx) if json.dumps(n) not in tried]
        for i in range(0, len(todo), 8):
            part = todo[i:i + 8]
            tried.update(map(json.dumps, part))
            shrink.runs += len(part)
            said = run(pool, [(f'{name}_s{shrink.runs}_{j}', n) for j, n in enumerate(part)])
            good = next((n for n, got in zip(part, said) if target in kinds(n, got, forget)), None)
            if good:
                tx, again = good, True
                steps.append(f'{len(tx["ixs"])} instructions, {", ".join(oddities(tx)) or "nothing broken"}')
                break
            if time.time() > until:
                break
    return tx, steps, not again


shrink.runs = 0


def main():
    p = argparse.ArgumentParser(prog='fuzz.sh')
    p.add_argument('seed', type=int)
    p.add_argument('--count', type=int, default=1000)
    p.add_argument('--minutes', type=float, default=9)
    p.add_argument('--forget', default='', help='numbers of NOTES.md to act as if unknown, 2,5')
    p.add_argument('--json', default=None)
    o = p.parse_args()
    began = time.time()
    end, forget = began + o.minutes * 60, {int(n) for n in o.forget.split(',') if n}
    procs = parity.start()
    pool = ThreadPoolExecutor(AT_ONCE)
    try:
        v = rpc('surfpool', 'getVersion')['result']
        print('agave', rpc('agave', 'getVersion')['result']['solana-core'], '| surfpool', v['surfnet-version'], 'with solana', v['solana-core'], '| seed', o.seed, '| forgotten:', o.forget or 'nothing', flush=True)
        for side in SIDES:
            Side(side).fund(BANK.pubkey(), 500 * 10**9)
        choice, done, known, new, broke, outcome = Choice(o.seed), [], Counter(), {}, [], Counter()
        while len(done) < o.count and time.time() < began + o.minutes * 60 * .7:
            batch = [choice.next() for _ in range(min(BATCH, o.count - len(done)))]
            said = run(pool, [(f'fuzz_{o.seed}_{len(done) + i}', tx) for i, tx in enumerate(batch)])
            for tx, got in zip(batch, said):
                n = len(done)
                choice.learn(tx, got)
                a = got['agave']
                outcome['broke' if any('broke' in v for v in got.values()) else 'went through' if 'result' in a['preflight'] else 'failed in a program' if any(' invoke [' in l for l in logs(a)) else 'refused before a program ran'] += 1
                if any('broke' in v for v in got.values()):
                    broke.append((n, {s: v.get('broke') for s, v in got.items()}))
                known.update({d[0] for d in differences(tx, got, forget) if d[0] is not None} if 'broke' not in str(list(got.values())[0].keys()) + str(list(got.values())[1].keys()) else ())
                fresh = kinds(tx, got, forget)
                for k in fresh:
                    new.setdefault(k, []).append(n)
                done.append({'n': n, 'transaction': tx, 'new': fresh, 'error': err(a)})
            print(f'{len(done)} transactions, {len(choice.answers)} different answers, {len(new)} kinds of new differences, {time.time() - began:.0f} s', flush=True)
        print('\nOf', len(done), 'transactions:', ', '.join(f'{n} {k}' for k, n in outcome.most_common()))
        print('The transactions have the sum', sha256(json.dumps([d['transaction'] for d in done]).encode()).hexdigest()[:16])
        print('Known differences:', ', '.join(f'number {k} in {n}' if k else f'rent or wording in {n}' for k, n in sorted(known.items())) or 'none')
        for n, why in broke:
            print(f'BROKE   {n}: {json.dumps(why)[:300]}')

        found, covered = [], set()
        for k, where_ in sorted(new.items(), key=lambda x: x[1][0]):
            if k in covered:
                continue
            first = min((done[n] for n in where_), key=lambda d: cost(d['transaction']))
            name, item = f'fuzz_{o.seed}_{first["n"]}', {'kind': k, 'transactions': where_}
            found.append(item)
            print(f'\nNEW     {k[0]}  (transaction {first["n"]}, seen in {len(where_)})\n      agave:    {k[1]}\n      surfpool: {k[2]}', flush=True)
            if time.time() > end:
                item['result'] = 'not made smaller, the time was up'
                print('    ' + item['result'])
                continue
            tx, steps, finished = shrink(pool, name, first['transaction'], k, forget, end)
            for s in steps:
                print('    smaller:', s)
            # The printed case itself, twice, with accounts nobody used before.
            twice = [run(pool, [(f'{name}_{x}{len(found)}', tx)], alone=True)[0] for x in 'ab']
            sure = [k in kinds(tx, got, forget) for got in twice]
            item.update(result=('' if finished else 'the time was up while making it smaller, ') + f'seen again {sum(sure)} of 2 times', steps=steps, transaction=tx, case=source(tx, name, f'{", ".join(oddities(tx)) or "Nothing broken"}', look=k[0].startswith('account')), differences=[d for d in differences(tx, twice[0], forget) if d[0] is None], answers=twice[0])
            if all(sure):
                covered.update(kinds(tx, twice[0], forget))
            print('    ' + item['result'] + '\n\n' + item['case'])
            for _, path, a, b in item['differences'][:12]:
                print(f'    {path}\n      agave:    {json.dumps(a, ensure_ascii=False)[:420]}\n      surfpool: {json.dumps(b, ensure_ascii=False)[:420]}', flush=True)
        print(f'\nSeed {o.seed}: {len(done)} transactions, {len(new)} kinds of new differences, {len(found)} cases, {shrink.runs} more runs to make them smaller, {time.time() - began:.0f} s')
        if o.json:
            json.dump({'seed': o.seed, 'forget': sorted(forget), 'outcome': outcome, 'known': known, 'broke': broke, 'found': found, 'transactions': done}, open(o.json, 'w'), indent=1)
    finally:
        for p in procs:
            p.kill()


if __name__ == '__main__':
    main()
