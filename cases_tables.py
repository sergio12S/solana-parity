# Address lookup table cases.
# Note: a table address is a PDA of (authority, recent slot), and the slot differs between the two
# chains, so the table address itself and the slot fields inside its 56-byte header can never match.
# That is why no case asks to `look` at the table account: the diff would be pure slot noise.
# Recipients are looked at instead, and loadedAddresses in the transaction meta carry the verdict.
from solders.address_lookup_table_account import AddressLookupTableAccount as _L

def _alt_slot(s):
    return rpc(s.name, 'getSlot', [{'commitment': 'confirmed'}])['result']

def _alt_create(s, me):
    """CreateLookupTable instruction and the table address for a recent slot."""
    slot = _alt_slot(s) - 1  # The confirmed slot itself is not in SlotHashes of Agave's preflight yet.
    table, bump = P.find_program_address([bytes(me.pubkey()), struct.pack('<Q', slot)], ALT)
    ix = I(ALT, u32(0) + struct.pack('<Q', slot) + u8(bump),
           [M(table, False, True), M(me.pubkey(), False, False), M(me.pubkey(), True, True), M(SYS, False, False)])
    return table, ix

def _alt_extend(table, authority, payer, addrs):
    return I(ALT, u32(2) + u64(len(addrs)) + b''.join(bytes(a) for a in addrs),
             [M(table, False, True), M(authority, True, False), M(payer, True, True), M(SYS, False, False)])

def _alt_simple(table, authority, n, extra=()):
    return I(ALT, u32(n), [M(table, False, True), M(authority, True, False), *extra])

def _alt_setup(s, me, addrs, *then):
    """Create and extend in one setup transaction, plus optional freeze/deactivate instructions."""
    table, create = _alt_create(s, me)
    s.do([create, _alt_extend(table, me.pubkey(), me.pubkey(), addrs), *then], [me])
    return table

def _alt_warm(s):
    """Wait until the slot has moved on, so freshly extended addresses may be loaded."""
    slot = _alt_slot(s)
    while _alt_slot(s) <= slot:
        time.sleep(0.25)

@case
def table_create_extend_use_v0(s, me):
    """Create, extend, then pay a loaded writable address in a v0 transaction"""
    who = key('alt-use-who').pubkey()
    table = _alt_setup(s, me, [who])
    _alt_warm(s)
    return s.sign([memo(b'v0'), transfer(me.pubkey(), who, 1_000_000)], [me],
                  tables=[_L(table, [who])]), {'look': [who]}

@case
def table_use_too_early(s, me):
    """Extend and use the new index in the same transaction, before it can be loaded"""
    who = key('alt-early-who').pubkey()
    table, create = _alt_create(s, me)
    s.do([create], [me])
    return s.sign([_alt_extend(table, me.pubkey(), me.pubkey(), [who]),
                   transfer(me.pubkey(), who, 1_000_000)], [me],
                  tables=[_L(table, [who])]), {'never_lands': True, 'look': [who]}

@case
def table_wrong_index(s, me):
    """Use index 1 of a table that holds one address"""
    have, want = key('alt-idx-have').pubkey(), key('alt-idx-want').pubkey()
    table = _alt_setup(s, me, [have])
    _alt_warm(s)
    # The client-side copy claims two entries, so the message names index 1; on chain there is none.
    return s.sign([transfer(me.pubkey(), want, 1_000_000)], [me],
                  tables=[_L(table, [have, want])]), {'never_lands': True, 'look': [have, want]}

@case
def table_index_swapped(s, me):
    """Index 0 holds another address than the client thinks, so the money goes there"""
    have, want = key('alt-swap-have').pubkey(), key('alt-swap-want').pubkey()
    table = _alt_setup(s, me, [have])
    _alt_warm(s)
    return s.sign([transfer(me.pubkey(), want, 1_000_000)], [me],
                  tables=[_L(table, [want])]), {'look': [have, want]}

@case
def table_extend_after_freeze(s, me):
    """Extend a frozen table"""
    who = key('alt-frozen-who').pubkey()
    table, create = _alt_create(s, me)
    s.do([create, _alt_extend(table, me.pubkey(), me.pubkey(), [who]),
          _alt_simple(table, me.pubkey(), 1)], [me])
    return s.sign([_alt_extend(table, me.pubkey(), me.pubkey(), [key('alt-frozen-more').pubkey()])], [me])

@case
def table_freeze_then_use_v0(s, me):
    """A frozen table still loads addresses in a v0 transaction"""
    who = key('alt-frzuse-who').pubkey()
    table, create = _alt_create(s, me)
    s.do([create, _alt_extend(table, me.pubkey(), me.pubkey(), [who]),
          _alt_simple(table, me.pubkey(), 1)], [me])
    _alt_warm(s)
    return s.sign([transfer(me.pubkey(), who, 1_000_000)], [me],
                  tables=[_L(table, [who])]), {'look': [who]}

@case
def table_deactivate_then_use_v0(s, me):
    """Use a table inside its deactivation cooldown"""
    who = key('alt-deact-who').pubkey()
    table = _alt_setup(s, me, [who])
    _alt_warm(s)
    s.do([_alt_simple(table, me.pubkey(), 3)], [me])
    return s.sign([transfer(me.pubkey(), who, 1_000_000)], [me],
                  tables=[_L(table, [who])]), {'look': [who]}

@case
def table_close_too_early(s, me):
    """Close a table before its deactivation cooldown is over"""
    who = key('alt-close-who').pubkey()
    table = _alt_setup(s, me, [who])
    s.do([_alt_simple(table, me.pubkey(), 3)], [me])
    return s.sign([_alt_simple(table, me.pubkey(), 4, [M(me.pubkey(), False, True)])], [me])

@case
def table_close_active(s, me):
    """Close a table that was never deactivated"""
    who = key('alt-active-who').pubkey()
    table = _alt_setup(s, me, [who])
    return s.sign([_alt_simple(table, me.pubkey(), 4, [M(me.pubkey(), False, True)])], [me])

@case
def table_extend_wrong_authority(s, me):
    """Extend somebody else's table"""
    who = key('alt-auth-who').pubkey()
    table = _alt_setup(s, me, [who])
    other = key('alt-auth-other')
    return s.sign([_alt_extend(table, other.pubkey(), me.pubkey(),
                                [key('alt-auth-more').pubkey()])], [me, other])

@case
def table_create_wrong_bump(s, me):
    """Create a table with a bump seed that does not derive any address"""
    # bump + 1 is 0 for a bump of 255, and 0 gives a valid address half of the time. So the slot is chosen.
    for slot in range(_alt_slot(s) - 1, 0, -1):
        seeds = [bytes(me.pubkey()), struct.pack('<Q', slot)]
        table, bump = P.find_program_address(seeds, ALT)
        if bump < 255:
            break
    ix = I(ALT, u32(0) + struct.pack('<Q', slot) + u8(bump + 1),
           [M(table, False, True), M(me.pubkey(), False, False), M(me.pubkey(), True, True), M(SYS, False, False)])
    return s.sign([ix], [me])

@case
def table_create_confirmed_slot(s, me):
    """Create a table for the slot that getSlot(confirmed) has just returned"""
    slot = _alt_slot(s)
    table, bump = P.find_program_address([bytes(me.pubkey()), struct.pack('<Q', slot)], ALT)
    return s.sign([I(ALT, u32(0) + struct.pack('<Q', slot) + u8(bump),
                     [M(table, False, True), M(me.pubkey(), False, False), M(me.pubkey(), True, True), M(SYS, False, False)])], [me])

@case
def table_close_then_use_v0(s, me):
    """Use a table after it was deactivated, cooled down and closed (slow: about 512 slots)"""
    who = key('alt-gone-who').pubkey()
    table = _alt_setup(s, me, [who])
    _alt_warm(s)
    s.do([_alt_simple(table, me.pubkey(), 3)], [me])
    # Close is refused until the deactivation slot leaves the slot hashes; retry until it lands.
    for _ in range(300):
        r = rpc(s.name, 'sendTransaction',
                [enc(s.sign([_alt_simple(table, me.pubkey(), 4, [M(me.pubkey(), False, True)])], [me])),
                 {'encoding': 'base64', 'preflightCommitment': 'confirmed'}])
        if 'result' in r:
            s.wait(r['result'])
            break
        time.sleep(2)
    else:
        raise RuntimeError('table never closed on ' + s.name)
    return s.sign([transfer(me.pubkey(), who, 1_000_000)], [me],
                  tables=[_L(table, [who])]), {'never_lands': True, 'look': [who]}

table_close_then_use_v0.slow = True
