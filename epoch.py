#!/usr/bin/env python3
"""The same stake steps after the first epoch boundary: Agave with 256 slots per epoch, Surfpool with surfnet_timeTravel.

  PROGRAM=epoch.py ./run.sh      about two minutes
"""
import base64, json, struct, time
import parity
from parity import *
parity.CASES.clear()
g = vars(parity)
n_delegate, native_key, n_split = g['n_delegate'], g['native_key'], g['n_split']
STAKE, CLOCK = g['STAKE'], g['CLOCK']
N_HISTORY = g['N_HISTORY']
epoch = lambda side: rpc(side, 'getEpochInfo', [{'commitment': 'confirmed'}])['result']['epoch']


def history(side):
    v = rpc(side, 'getAccountInfo', [str(N_HISTORY), {'encoding': 'base64', 'commitment': 'confirmed'}])['result']['value']
    data = base64.b64decode(v['data'][0])
    count = struct.unpack_from('<Q', data)[0]
    return {'space': len(data), 'entries': [struct.unpack_from('<4Q', data, 8 + 32 * i) for i in range(min(count, 3))]}


def attempt(side, tx):
    raw = enc(tx)
    sim = rpc(side, 'simulateTransaction', [raw, {'encoding': 'base64', 'commitment': 'confirmed', 'sigVerify': False}])
    v = (sim.get('result') or {}).get('value') or sim
    r = rpc(side, 'sendTransaction', [raw, {'encoding': 'base64', 'skipPreflight': True}])
    st = Side(side).wait(r['result']) if 'result' in r else r
    return {'simulated': v.get('err', v), 'logs': v.get('logs'), 'landed': st and st.get('err', 'ok') or ('ok' if st else None)}


def steps(side, tag, forward):
    s, out = Side(side), {}
    me = {n: key(f'epoch {tag} {n}') for n in ('deactivate', 'split', 'early', 'delegate')}
    stake = {}
    for n, k in me.items():
        s.fund(k.pubkey(), 10 * 10**9)
        if n != 'delegate':
            stake[n] = n_delegate(s, k, 2 * 10**9)
        else:
            stake[n] = g['n_stake'](s, k, 2 * 10**9), g['n_vote'](s, k)
    dest = native_key(me['split'], 'dest')
    g['native_setup'](s, [create(me['split'].pubkey(), dest.pubkey(), s.rent(200), 200, STAKE)], [me['split'], dest])
    out['before'] = {'epoch': epoch(side), 'history': history(side)}
    was = epoch(side)
    forward(was)
    for _ in range(400):
        if epoch(side) > was:
            break
        time.sleep(.5)
    time.sleep(3)
    out['after'] = {'epoch': epoch(side), 'history': history(side)}
    w = lambda a: M(a, False, True)
    r = lambda a: M(a, False, False)
    sg = lambda k: M(k.pubkey(), True, False)
    out['deactivate'] = attempt(side, s.sign([I(STAKE, u32(5), [w(stake['deactivate']), r(CLOCK), sg(me['deactivate'])])], [me['deactivate']]))
    out['split'] = attempt(side, s.sign([I(STAKE, u32(3) + u64(10**9), [w(stake['split']), w(dest.pubkey()), sg(me['split'])])], [me['split']]))
    boss = native_key(me['early'], 'withdrawer')
    out['withdraw'] = attempt(side, s.sign([I(STAKE, u32(4) + u64(10**9), [w(stake['early']), w(me['early'].pubkey()), r(CLOCK), r(N_HISTORY), sg(boss)])], [me['early'], boss]))
    a, vote = stake['delegate']
    out['delegate new stake'] = attempt(side, s.sign([I(STAKE, u32(2), [w(a), r(vote), r(CLOCK), r(N_HISTORY), r(g['N_CONFIG']), sg(me['delegate'])])], [me['delegate']]))
    return out


parity.os.environ['AGAVE_ARGS'] = '--slots-per-epoch 256'
procs = parity.start()
try:
    got = {'agave': steps('agave', 'a', lambda e: None),
           'surfpool': steps('surfpool', 'a', lambda e: print('timeTravel', json.dumps(rpc('surfpool', 'surfnet_timeTravel', [{'absoluteEpoch': e + 1}]))[:300]))}
    print(json.dumps(got, indent=1))
finally:
    for p in procs:
        p.kill()
