//! Time-locked deposits: send any token to this contract and it holds the amount until the lock
//! expires, then pays it back to the sender.
//!
//! It shows the parts a contract that holds funds needs: reacting to a transfer notification,
//! a table with two secondary indexes, a singleton for settings, inline transfers, action return
//! values, and erasing rows while walking an index.
//!
//! The contract account needs the `eosio.code` permission to send the payouts.

//@abi action setconfig(paused:bool, lock_seconds:uint32)
//@abi action withdraw(owner:name, id:uint64) -> asset
//@abi action sweep(limit:uint32) -> uint32
//@abi action count(owner:name) -> uint32
//@abi table deposits i64 { id:uint64, owner:name, contract:name, quantity:asset, unlock_at:uint32 }
//@abi table config i64 { paused:bool, next_id:uint64, lock_seconds:uint32 }

use antelope_sdk::*;

const DEPOSITS: Name = Name::new("deposits");
const CONFIG: Name = Name::new("config");
const TRANSFER: Name = Name::new("transfer");

/// Index 0: `(owner, id)`, to list one owner's deposits.
const BY_OWNER: usize = 0;
/// Index 1: unlock time, to find what can be paid out.
const BY_UNLOCK: usize = 1;

struct Deposit {
    id: u64,
    owner: Name,
    contract: Name,
    quantity: Asset,
    unlock_at: u32,
}

impl Pack for Deposit {
    fn pack(&self, out: &mut Vec<u8>) {
        self.id.pack(out);
        self.owner.pack(out);
        self.contract.pack(out);
        self.quantity.pack(out);
        self.unlock_at.pack(out);
    }
}

impl Unpack for Deposit {
    fn unpack(input: &mut Reader<'_>) -> Option<Self> {
        Some(Self {
            id: u64::unpack(input)?,
            owner: Name::unpack(input)?,
            contract: Name::unpack(input)?,
            quantity: Asset::unpack(input)?,
            unlock_at: u32::unpack(input)?,
        })
    }
}

fn owner_key(owner: Name, id: u64) -> u128 {
    ((owner.as_u64() as u128) << 64) | id as u128
}

impl Row for Deposit {
    const SECONDARY: &'static [KeyKind] = &[KeyKind::U128, KeyKind::U64];

    fn primary_key(&self) -> u64 {
        self.id
    }

    fn secondary(&self, index: usize) -> Key {
        match index {
            BY_OWNER => Key::U128(owner_key(self.owner, self.id)),
            _ => Key::U64(self.unlock_at as u64),
        }
    }
}

struct Config {
    paused: bool,
    next_id: u64,
    lock_seconds: u32,
}

impl Pack for Config {
    fn pack(&self, out: &mut Vec<u8>) {
        self.paused.pack(out);
        self.next_id.pack(out);
        self.lock_seconds.pack(out);
    }
}

impl Unpack for Config {
    fn unpack(input: &mut Reader<'_>) -> Option<Self> {
        Some(Self {
            paused: bool::unpack(input)?,
            next_id: u64::unpack(input)?,
            lock_seconds: u32::unpack(input)?,
        })
    }
}

fn config(this: Name) -> Singleton<Config> {
    Singleton::new(this, this.as_u64(), CONFIG)
}

fn load_config(this: Name) -> Config {
    config(this).get().unwrap_or(Config {
        paused: false,
        next_id: 1,
        lock_seconds: 60,
    })
}

fn deposits(this: Name) -> Table<Deposit> {
    Table::new(this, this.as_u64(), DEPOSITS)
}

fn pay_out(this: Name, deposit: &Deposit) {
    Action::new(
        deposit.contract,
        TRANSFER,
        PermissionLevel::active(this),
        &Transfer {
            from: this,
            to: deposit.owner,
            quantity: deposit.quantity,
            memo: format!("deposit {} unlocked", deposit.id),
        },
    )
    .send();
}

/// Runs when any token contract notifies this account of a transfer.
fn on_transfer(this: Name, token: Name) {
    let t: Transfer = read_action();
    // Only incoming transfers are deposits. A token contract also notifies the sender, which is
    // this contract whenever it pays out.
    if t.to != this || t.from == this {
        return;
    }
    let mut cfg = load_config(this);
    check(!cfg.paused, "deposits are paused");
    check(
        t.quantity.is_valid() && t.quantity.amount > 0,
        "invalid quantity",
    );

    let id = cfg.next_id;
    cfg.next_id += 1;
    let unlock_at = match current_time_sec().checked_add(cfg.lock_seconds) {
        Some(v) => v,
        None => assert_fail("lock time overflow"),
    };
    // The contract pays for the row: a notification cannot bill memory to another account.
    deposits(this).insert(
        this,
        &Deposit {
            id,
            owner: t.from,
            contract: token,
            quantity: t.quantity,
            unlock_at,
        },
    );
    config(this).set(this, &cfg);
}

fn setconfig(this: Name, paused: bool, lock_seconds: u32) {
    require_auth(this);
    let mut cfg = load_config(this);
    cfg.paused = paused;
    cfg.lock_seconds = lock_seconds;
    config(this).set(this, &cfg);
}

fn withdraw(this: Name, owner: Name, id: u64) {
    require_auth(owner);
    let table = deposits(this);
    let deposit = table.get(id, "deposit not found");
    check(deposit.owner == owner, "deposit belongs to another account");
    check(
        current_time_sec() >= deposit.unlock_at,
        "deposit is still locked",
    );
    table.erase(id);
    pay_out(this, &deposit);
    set_return(&deposit.quantity);
}

/// Pays out up to `limit` unlocked deposits, oldest unlock time first. Anyone may call it.
fn sweep(this: Name, limit: u32) {
    let table = deposits(this);
    let index = table.index(BY_UNLOCK);
    let now = current_time_sec();
    let mut paid = 0u32;
    let mut cursor = index.first();
    while let Some(deposit) = cursor {
        if paid >= limit || deposit.unlock_at > now {
            break;
        }
        // Step first: the current row is about to be erased.
        cursor = index.next(&deposit);
        table.erase(deposit.id);
        pay_out(this, &deposit);
        paid += 1;
    }
    set_return(&paid);
}

fn count(this: Name, owner: Name) {
    let table = deposits(this);
    let index = table.index(BY_OWNER);
    let mut n = 0u32;
    let mut cursor = index.lower_bound(Key::U128(owner_key(owner, 0)));
    while let Some(deposit) = cursor {
        if deposit.owner != owner {
            break;
        }
        n += 1;
        cursor = index.next(&deposit);
    }
    set_return(&n);
}

#[no_mangle]
pub extern "C" fn apply(receiver: u64, code: u64, action: u64) {
    let this = Name(receiver);
    if code != receiver {
        if action == TRANSFER.as_u64() {
            on_transfer(this, Name(code));
        }
        return;
    }
    if action == name("setconfig") {
        let (paused, lock_seconds): (bool, u32) = read_action();
        setconfig(this, paused, lock_seconds);
    } else if action == name("withdraw") {
        let (owner, id): (Name, u64) = read_action();
        withdraw(this, owner, id);
    } else if action == name("sweep") {
        let limit: u32 = read_action();
        sweep(this, limit);
    } else if action == name("count") {
        let owner: Name = read_action();
        count(this, owner);
    } else {
        check(false, "unknown action");
    }
}
