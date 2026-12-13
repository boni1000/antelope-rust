//! Fungible token with the standard interface: `create`, `issue`, `retire`, `transfer`, `open`
//! and `close`, a balance row per holder and a supply row per symbol.
//!
//! It shows typed rows, tables scoped by account and by symbol, notifications to both sides of
//! a transfer, and who pays for a row.

//@abi action create(issuer:name, maximum_supply:asset)
//@abi action issue(to:name, quantity:asset, memo:string)
//@abi action retire(quantity:asset, memo:string)
//@abi action transfer(from:name, to:name, quantity:asset, memo:string)
//@abi action open(owner:name, symbol:symbol, ram_payer:name)
//@abi action close(owner:name, symbol:symbol)
//@abi table accounts i64 { balance:asset }
//@abi table stat i64 { supply:asset, max_supply:asset, issuer:name }

use antelope_sdk::*;

const ACCOUNTS: Name = Name::new("accounts");
const STAT: Name = Name::new("stat");

/// Balance of one holder in one symbol. Scope: the holder. Key: the symbol code.
struct Account {
    balance: Asset,
}

impl Pack for Account {
    fn pack(&self, out: &mut Vec<u8>) {
        self.balance.pack(out);
    }
}

impl Unpack for Account {
    fn unpack(input: &mut Reader<'_>) -> Option<Self> {
        Some(Self {
            balance: Asset::unpack(input)?,
        })
    }
}

impl Row for Account {
    fn primary_key(&self) -> u64 {
        self.balance.symbol.code().raw()
    }
}

/// Supply of one symbol. Scope and key: the symbol code.
struct Stat {
    supply: Asset,
    max_supply: Asset,
    issuer: Name,
}

impl Pack for Stat {
    fn pack(&self, out: &mut Vec<u8>) {
        self.supply.pack(out);
        self.max_supply.pack(out);
        self.issuer.pack(out);
    }
}

impl Unpack for Stat {
    fn unpack(input: &mut Reader<'_>) -> Option<Self> {
        Some(Self {
            supply: Asset::unpack(input)?,
            max_supply: Asset::unpack(input)?,
            issuer: Name::unpack(input)?,
        })
    }
}

impl Row for Stat {
    fn primary_key(&self) -> u64 {
        self.supply.symbol.code().raw()
    }
}

fn stats(this: Name, code: SymbolCode) -> Table<Stat> {
    Table::new(this, code.raw(), STAT)
}

fn accounts(this: Name, owner: Name) -> Table<Account> {
    Table::new(this, owner.as_u64(), ACCOUNTS)
}

fn sub_balance(this: Name, owner: Name, value: Asset) {
    let table = accounts(this, owner);
    let mut row = table.get(value.symbol.code().raw(), "no balance object found");
    check(row.balance.amount >= value.amount, "overdrawn balance");
    row.balance = row.balance.minus(value);
    table.update(owner, &row);
}

fn add_balance(this: Name, owner: Name, value: Asset, payer: Name) {
    let table = accounts(this, owner);
    match table.find(value.symbol.code().raw()) {
        None => table.insert(payer, &Account { balance: value }),
        Some(mut row) => {
            row.balance = row.balance.plus(value);
            table.update(Name::EMPTY, &row);
        }
    }
}

fn create(this: Name, issuer: Name, maximum_supply: Asset) {
    require_auth(this);
    check(maximum_supply.symbol.is_valid(), "invalid symbol name");
    check(maximum_supply.is_valid(), "invalid supply");
    check(maximum_supply.amount > 0, "max-supply must be positive");

    let code = maximum_supply.symbol.code();
    let table = stats(this, code);
    check(
        !table.contains(code.raw()),
        "token with symbol already exists",
    );
    table.insert(
        this,
        &Stat {
            supply: Asset::new(0, maximum_supply.symbol),
            max_supply: maximum_supply,
            issuer,
        },
    );
}

fn issue(this: Name, to: Name, quantity: Asset, memo: &str) {
    check(quantity.symbol.is_valid(), "invalid symbol name");
    check(memo.len() <= 256, "memo has more than 256 bytes");

    let code = quantity.symbol.code();
    let table = stats(this, code);
    let mut st = table.get(
        code.raw(),
        "token with symbol does not exist, create token before issue",
    );
    check(
        to == st.issuer,
        "tokens can only be issued to issuer account",
    );
    require_auth(st.issuer);
    check(quantity.is_valid(), "invalid quantity");
    check(quantity.amount > 0, "must issue positive quantity");
    check(
        quantity.symbol == st.supply.symbol,
        "symbol precision mismatch",
    );
    check(
        quantity.amount <= st.max_supply.amount - st.supply.amount,
        "quantity exceeds available supply",
    );

    st.supply = st.supply.plus(quantity);
    let issuer = st.issuer;
    table.update(issuer, &st);
    add_balance(this, issuer, quantity, issuer);
}

fn retire(this: Name, quantity: Asset, memo: &str) {
    check(quantity.symbol.is_valid(), "invalid symbol name");
    check(memo.len() <= 256, "memo has more than 256 bytes");

    let code = quantity.symbol.code();
    let table = stats(this, code);
    let mut st = table.get(code.raw(), "token with symbol does not exist");
    require_auth(st.issuer);
    check(quantity.is_valid(), "invalid quantity");
    check(quantity.amount > 0, "must retire positive quantity");
    check(
        quantity.symbol == st.supply.symbol,
        "symbol precision mismatch",
    );

    st.supply = st.supply.minus(quantity);
    let issuer = st.issuer;
    table.update(issuer, &st);
    sub_balance(this, issuer, quantity);
}

fn transfer(this: Name, t: &Transfer) {
    check(t.from != t.to, "cannot transfer to self");
    require_auth(t.from);
    check(is_account(t.to), "to account does not exist");

    let code = t.quantity.symbol.code();
    let st = stats(this, code).get(code.raw(), "unable to find key");

    require_recipient(t.from);
    require_recipient(t.to);

    check(t.quantity.is_valid(), "invalid quantity");
    check(t.quantity.amount > 0, "must transfer positive quantity");
    check(
        t.quantity.symbol == st.supply.symbol,
        "symbol precision mismatch",
    );
    check(t.memo.len() <= 256, "memo has more than 256 bytes");

    let payer = if has_auth(t.to) { t.to } else { t.from };
    sub_balance(this, t.from, t.quantity);
    add_balance(this, t.to, t.quantity, payer);
}

fn open(this: Name, owner: Name, symbol: Symbol, ram_payer: Name) {
    require_auth(ram_payer);
    check(is_account(owner), "owner account does not exist");

    let code = symbol.code();
    let st = stats(this, code).get(code.raw(), "symbol does not exist");
    check(st.supply.symbol == symbol, "symbol precision mismatch");

    let table = accounts(this, owner);
    if !table.contains(code.raw()) {
        table.insert(
            ram_payer,
            &Account {
                balance: Asset::new(0, symbol),
            },
        );
    }
}

fn close(this: Name, owner: Name, symbol: Symbol) {
    require_auth(owner);
    let table = accounts(this, owner);
    let row = table.get(
        symbol.code().raw(),
        "Balance row already deleted or never existed. Action won't have any effect.",
    );
    check(
        row.balance.amount == 0,
        "Cannot close because the balance is not zero.",
    );
    table.erase(symbol.code().raw());
}

#[no_mangle]
pub extern "C" fn apply(receiver: u64, code: u64, action: u64) {
    if code != receiver {
        return;
    }
    let this = Name(receiver);
    if action == name("create") {
        let (issuer, maximum_supply): (Name, Asset) = read_action();
        create(this, issuer, maximum_supply);
    } else if action == name("issue") {
        let (to, quantity, memo): (Name, Asset, String) = read_action();
        issue(this, to, quantity, &memo);
    } else if action == name("retire") {
        let (quantity, memo): (Asset, String) = read_action();
        retire(this, quantity, &memo);
    } else if action == name("transfer") {
        let t: Transfer = read_action();
        transfer(this, &t);
    } else if action == name("open") {
        let (owner, symbol, ram_payer): (Name, Symbol, Name) = read_action();
        open(this, owner, symbol, ram_payer);
    } else if action == name("close") {
        let (owner, symbol): (Name, Symbol) = read_action();
        close(this, owner, symbol);
    } else {
        check(false, "unknown action");
    }
}
