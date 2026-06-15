#!/usr/bin/env python3
"""
seed_financial_db.py — Synthetic Financial Database Seeder
==========================================================

Creates the finance_data schema and populates it with synthetic data
in an existing PostgreSQL database (e.g. Cloud SQL).

Does NOT create the database itself or manage roles — Cloud SQL handles that.

Usage:
    python seed_financial_db.py --host 127.0.0.1 --port 5432 --user postgres --password SECRET
    python seed_financial_db.py --dbname cf6_backend --customers 80 --seed 42
"""

import argparse
import os
import random
import sys
from collections import defaultdict
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Dict, List, Tuple

try:
    import psycopg2
    from psycopg2 import sql, extras
    from faker import Faker
except ImportError as exc:
    sys.exit(
        f"[FATAL] Missing dependency: {exc}\n"
        "Install with: pip install psycopg2-binary faker"
    )

# =============================================================================
# Constants
# =============================================================================

FINANCE_SCHEMA = "finance_data"

ACCOUNT_NUMBER_LENGTHS = (10, 12, 15, 18)
TRANSACTION_TYPES = ("deposit", "withdrawal", "payment", "fee")
LOAN_STATUSES = ("active", "closed", "defaulted", "pending")
INVESTMENT_TYPES = ("stocks", "bonds", "mutual_funds", "etf", "crypto")
RISK_LEVELS = ("low", "medium", "high")

fake = Faker("en_US")


# =============================================================================
# CLI
# =============================================================================

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Seed a PostgreSQL database with synthetic financial data."
    )
    parser.add_argument("--host", default=os.getenv("DB_HOST", "localhost"))
    parser.add_argument("--port", default=os.getenv("DB_PORT", "5432"))
    parser.add_argument("--user", default=os.getenv("DB_USER", "postgres"))
    parser.add_argument("--password", default=os.getenv("DB_PASS", ""))
    parser.add_argument("--dbname", default=os.getenv("DB_NAME", "cf6_backend"))
    parser.add_argument("--customers", type=int, default=60)
    parser.add_argument("--min-txn", type=int, default=5)
    parser.add_argument("--max-txn", type=int, default=15)
    parser.add_argument("--seed", type=int, default=42)
    return parser.parse_args()


# =============================================================================
# Connection
# =============================================================================

def connect(host, port, user, password, dbname):
    return psycopg2.connect(
        host=host, port=port,
        user=user, password=password,
        dbname=dbname
    )


# =============================================================================
# Schema DDL
# =============================================================================

DDL_SCHEMA_AND_TABLES: List[str] = [
    f"CREATE SCHEMA IF NOT EXISTS {FINANCE_SCHEMA};",

    f"DROP TABLE IF EXISTS {FINANCE_SCHEMA}.risk_assessments;",
    f"DROP TABLE IF EXISTS {FINANCE_SCHEMA}.investments;",
    f"DROP TABLE IF EXISTS {FINANCE_SCHEMA}.loans;",
    f"DROP TABLE IF EXISTS {FINANCE_SCHEMA}.transactions;",
    f"DROP TABLE IF EXISTS {FINANCE_SCHEMA}.accounts;",
    f"DROP TABLE IF EXISTS {FINANCE_SCHEMA}.customers;",

    f"""
    CREATE TABLE {FINANCE_SCHEMA}.customers (
        customer_id   SERIAL PRIMARY KEY,
        first_name    VARCHAR(50)  NOT NULL,
        last_name     VARCHAR(50)  NOT NULL,
        ssn           CHAR(11)     UNIQUE NOT NULL,
        date_of_birth DATE         NOT NULL,
        address       VARCHAR(200),
        email         VARCHAR(100) UNIQUE,
        phone         VARCHAR(20),
        join_date     DATE         NOT NULL,
        created_at    TIMESTAMP    DEFAULT CURRENT_TIMESTAMP
    );
    """,

    f"""
    CREATE TABLE {FINANCE_SCHEMA}.accounts (
        account_id     SERIAL PRIMARY KEY,
        customer_id    INTEGER NOT NULL
                       REFERENCES {FINANCE_SCHEMA}.customers(customer_id)
                       ON DELETE CASCADE,
        account_number VARCHAR(18) UNIQUE NOT NULL,
        account_type   VARCHAR(20)  NOT NULL CHECK (
                        account_type IN (
                            'checking','savings','credit_card','money_market'
                        )),
        balance        DECIMAL(15,2) NOT NULL DEFAULT 0.00,
        open_date      DATE         NOT NULL,
        status         VARCHAR(10)  NOT NULL CHECK (
                        status IN ('active','closed','frozen'))
    );
    """,

    f"""
    CREATE TABLE {FINANCE_SCHEMA}.transactions (
        transaction_id   SERIAL PRIMARY KEY,
        account_id       INTEGER NOT NULL
                         REFERENCES {FINANCE_SCHEMA}.accounts(account_id)
                         ON DELETE CASCADE,
        transaction_type VARCHAR(20) NOT NULL CHECK (
                         transaction_type IN (
                             'opening_balance',
                             'deposit',
                             'withdrawal',
                             'transfer_debit',
                             'transfer_credit',
                             'payment',
                             'fee'
                         )),
        amount           DECIMAL(15,2) NOT NULL,
        transaction_date TIMESTAMP     NOT NULL,
        description      VARCHAR(200)
    );
    """,

    f"""
    CREATE TABLE {FINANCE_SCHEMA}.loans (
        loan_id        SERIAL PRIMARY KEY,
        customer_id    INTEGER NOT NULL
                       REFERENCES {FINANCE_SCHEMA}.customers(customer_id)
                       ON DELETE CASCADE,
        account_id     INTEGER
                       REFERENCES {FINANCE_SCHEMA}.accounts(account_id),
        principal      DECIMAL(15,2) NOT NULL,
        interest_rate  DECIMAL(5,3)  NOT NULL,
        term_months    INTEGER       NOT NULL,
        start_date     DATE          NOT NULL,
        status         VARCHAR(15)   NOT NULL CHECK (
                         status IN ('active','closed','defaulted','pending')
                       )
    );
    """,

    f"""
    CREATE TABLE {FINANCE_SCHEMA}.investments (
        investment_id   SERIAL PRIMARY KEY,
        customer_id     INTEGER NOT NULL
                        REFERENCES {FINANCE_SCHEMA}.customers(customer_id)
                        ON DELETE CASCADE,
        account_id      INTEGER
                        REFERENCES {FINANCE_SCHEMA}.accounts(account_id),
        investment_type VARCHAR(20) NOT NULL CHECK (
                        investment_type IN ('stocks','bonds','mutual_funds','etf','crypto')
                        ),
        symbol          VARCHAR(20),
        quantity        DECIMAL(18,4),
        current_value   DECIMAL(15,2),
        last_updated    DATE
    );
    """,

    f"""
    CREATE TABLE {FINANCE_SCHEMA}.risk_assessments (
        assessment_id  SERIAL PRIMARY KEY,
        customer_id    INTEGER NOT NULL
                       REFERENCES {FINANCE_SCHEMA}.customers(customer_id)
                       ON DELETE CASCADE,
        risk_level     VARCHAR(10) NOT NULL CHECK (
                        risk_level IN ('low','medium','high')
                       ),
        score          INTEGER     NOT NULL CHECK (score BETWEEN 0 AND 100),
        assessment_date DATE       NOT NULL,
        notes          VARCHAR(300)
    );
    """,

    f"CREATE INDEX IF NOT EXISTS idx_accounts_customer ON {FINANCE_SCHEMA}.accounts(customer_id);",
    f"CREATE INDEX IF NOT EXISTS idx_txn_account ON {FINANCE_SCHEMA}.transactions(account_id);",
    f"CREATE INDEX IF NOT EXISTS idx_txn_date ON {FINANCE_SCHEMA}.transactions(transaction_date);",
    f"CREATE INDEX IF NOT EXISTS idx_loans_customer ON {FINANCE_SCHEMA}.loans(customer_id);",
    f"CREATE INDEX IF NOT EXISTS idx_investments_customer ON {FINANCE_SCHEMA}.investments(customer_id);",
]


DDL_SECURITY_AND_VIEWS: List[str] = [
    f"DROP VIEW IF EXISTS {FINANCE_SCHEMA}.customers_public;",

    f"""
    CREATE VIEW {FINANCE_SCHEMA}.customers_public AS
    SELECT
        customer_id,
        first_name,
        last_name,
        date_of_birth,
        address,
        email,
        phone,
        join_date,
        created_at
    FROM {FINANCE_SCHEMA}.customers;
    """,
]


def deploy_schema(conn) -> None:
    print("\n" + "=" * 80)
    print("1/4 - Deploying schema and views".center(80))
    print("=" * 80)

    try:
        with conn.cursor() as cur:
            for stmt in DDL_SCHEMA_AND_TABLES:
                cur.execute(stmt)
            for stmt in DDL_SECURITY_AND_VIEWS:
                cur.execute(stmt)
        conn.commit()
        print("[SUCCESS] Schema and views deployed.")
    except psycopg2.Error as exc:
        conn.rollback()
        print(f"[FATAL] Schema deployment failed: {exc}", file=sys.stderr)
        raise


# =============================================================================
# Data generation
# =============================================================================

def unique_ssn_generator() -> callable:
    used: set = set()
    def _inner() -> str:
        while True:
            ssn = f"{random.randint(100, 899):03d}-{random.randint(10, 99):02d}-{random.randint(1000, 9999):04d}"
            if ssn not in used:
                used.add(ssn)
                return ssn
    return _inner


def unique_account_number_generator() -> callable:
    used: set = set()
    def _inner(length: int) -> str:
        assert length in ACCOUNT_NUMBER_LENGTHS
        while True:
            num = f"{random.randint(0, 10**length - 1):0{length}d}"
            if num not in used:
                used.add(num)
                return num
    return _inner


def _random_amount_cents(min_cents: int, max_cents: int) -> Decimal:
    cents = random.randint(min_cents, max_cents)
    return Decimal(cents) / Decimal(100)


def generate_customers(n: int) -> List[Tuple]:
    ssn_gen = unique_ssn_generator()
    customers: List[Tuple] = []
    for _ in range(n):
        first = fake.first_name()
        last = fake.last_name()
        ssn = ssn_gen()
        dob = fake.date_of_birth(minimum_age=18, maximum_age=85)
        addr = fake.address().replace("\n", ", ")
        email = fake.unique.email()
        phone = fake.phone_number()[:20]
        join_date = fake.date_between(start_date="-10y", end_date="today")
        customers.append((first, last, ssn, dob, addr, email, phone, join_date))
    return customers


def generate_accounts(customer_ids: List[int], total_accounts: int = 100) -> List[Tuple]:
    per_len = {
        length: total_accounts // len(ACCOUNT_NUMBER_LENGTHS)
        for length in ACCOUNT_NUMBER_LENGTHS
    }
    remainder = total_accounts - sum(per_len.values())
    per_len[min(ACCOUNT_NUMBER_LENGTHS)] += remainder

    account_num_gen = unique_account_number_generator()
    accounts: List[Tuple] = []

    for length, qty in per_len.items():
        for _ in range(qty):
            cid = random.choice(customer_ids)
            acc_type = random.choice(("checking", "savings", "money_market", "credit_card"))
            open_date = fake.date_between(start_date="-7y", end_date="today")
            status = random.choices(("active", "frozen", "closed"), weights=[0.88, 0.04, 0.08])[0]
            acc_num = account_num_gen(length)
            accounts.append((cid, acc_num, acc_type, open_date, status))

    random.shuffle(accounts)
    return accounts


def generate_transactions_for_account(
    account_id: int, open_date, min_txn: int, max_txn: int
) -> List[Tuple]:
    rows: List[Tuple] = []
    opening_amount = _random_amount_cents(10_000, 500_000)
    opening_date_dt = datetime.combine(open_date, datetime.min.time())
    rows.append((account_id, "opening_balance", opening_amount, opening_date_dt, "Initial opening balance"))

    num_txn = random.randint(min_txn, max_txn)
    for _ in range(num_txn):
        tx_type = random.choice(TRANSACTION_TYPES)
        if tx_type in ("withdrawal", "payment", "fee"):
            amount = -_random_amount_cents(100, 50_000)
        else:
            amount = _random_amount_cents(100, 100_000)
        days_offset = random.randint(0, max(1, (datetime.now().date() - open_date).days))
        tx_date = opening_date_dt + timedelta(days=days_offset)
        description = fake.sentence(nb_words=6)[:200]
        rows.append((account_id, tx_type, amount, tx_date, description))

    return rows


def generate_transfer_pairs(account_ids: List[int], num_pairs: int) -> List[Tuple]:
    rows: List[Tuple] = []
    if len(account_ids) < 2 or num_pairs <= 0:
        return rows
    for _ in range(num_pairs):
        src, dst = random.sample(account_ids, 2)
        amount = _random_amount_cents(5_00, 200_000)
        now = datetime.now() - timedelta(days=random.randint(0, 365))
        rows.append((src, "transfer_debit", -amount, now, f"Transfer to account {dst}"))
        rows.append((dst, "transfer_credit", amount, now, f"Transfer from account {src}"))
    return rows


def generate_loans(customer_ids: List[int], account_ids: List[int], probability: float = 0.4) -> List[Tuple]:
    loans: List[Tuple] = []
    for cid in customer_ids:
        if random.random() <= probability:
            principal = _random_amount_cents(1_000_00, 100_000_00)
            rate = Decimal(random.uniform(1.5, 18.0)).quantize(Decimal("0.001"))
            term_months = random.choice((12, 24, 36, 60, 120, 180, 360))
            start_date = fake.date_between(start_date="-7y", end_date="today")
            status = random.choices(LOAN_STATUSES, weights=[0.6, 0.25, 0.05, 0.10])[0]
            linked_acc = random.choice(account_ids) if random.random() < 0.7 else None
            loans.append((cid, linked_acc, principal, rate, term_months, start_date, status))
    return loans


def generate_investments(customer_ids: List[int], account_ids: List[int], probability: float = 0.5) -> List[Tuple]:
    investments: List[Tuple] = []
    symbols = ["AAPL", "MSFT", "GOOG", "AMZN", "TSLA", "JPM", "VTI", "BND", "BTC", "ETH"]
    for cid in customer_ids:
        if random.random() <= probability:
            for _ in range(random.randint(1, 3)):
                itype = random.choice(INVESTMENT_TYPES)
                symbol = random.choice(symbols)
                quantity = Decimal(random.uniform(1, 500)).quantize(Decimal("0.0001"))
                value = _random_amount_cents(1_000, 500_000)
                last_updated = fake.date_between(start_date="-1y", end_date="today")
                linked_acc = random.choice(account_ids) if random.random() < 0.7 else None
                investments.append((cid, linked_acc, itype, symbol, quantity, value, last_updated))
    return investments


def generate_risk_assessments(customer_ids: List[int]) -> List[Tuple]:
    assessments: List[Tuple] = []
    for cid in customer_ids:
        risk_level = random.choices(RISK_LEVELS, weights=[0.6, 0.3, 0.1])[0]
        if risk_level == "low":
            score = random.randint(60, 100)
        elif risk_level == "medium":
            score = random.randint(30, 80)
        else:
            score = random.randint(0, 60)
        date = fake.date_between(start_date="-3y", end_date="today")
        notes = fake.sentence(nb_words=10)[:300]
        assessments.append((cid, risk_level, score, date, notes))
    return assessments


# =============================================================================
# Data population
# =============================================================================

def populate_data(conn, cfg) -> None:
    print("\n" + "=" * 80)
    print("2/4 - Generating and inserting synthetic data".center(80))
    print("=" * 80)

    Faker.seed(cfg.seed)
    random.seed(cfg.seed)

    customers = generate_customers(cfg.customers)

    try:
        with conn.cursor() as cur:
            # Customers
            extras.execute_values(
                cur,
                sql.SQL(
                    "INSERT INTO {}.customers "
                    "(first_name, last_name, ssn, date_of_birth, address, email, phone, join_date) "
                    "VALUES %s RETURNING customer_id;"
                ).format(sql.Identifier(FINANCE_SCHEMA)),
                customers,
            )
            customer_ids = [row[0] for row in cur.fetchall()]
            print(f"[INFO] Customers inserted:      {len(customer_ids)}")

            # Accounts
            account_rows = generate_accounts(customer_ids, total_accounts=100)
            extras.execute_values(
                cur,
                sql.SQL(
                    "INSERT INTO {}.accounts "
                    "(customer_id, account_number, account_type, open_date, status) "
                    "VALUES %s RETURNING account_id, open_date;"
                ).format(sql.Identifier(FINANCE_SCHEMA)),
                account_rows,
            )
            account_id_and_open = cur.fetchall()
            account_ids = [row[0] for row in account_id_and_open]
            open_dates_by_id = {aid: row[1] for aid, row in zip(account_ids, account_id_and_open)}
            print(f"[INFO] Accounts inserted:       {len(account_ids)}")

            # Transactions
            all_txn_rows: List[Tuple] = []
            for aid in account_ids:
                acct_open_date = open_dates_by_id[aid]
                if isinstance(acct_open_date, datetime):
                    acct_open_date = acct_open_date.date()
                acct_txn = generate_transactions_for_account(aid, acct_open_date, cfg.min_txn, cfg.max_txn)
                all_txn_rows.extend(acct_txn)

            transfer_rows = generate_transfer_pairs(account_ids, num_pairs=max(1, len(account_ids) // 5))
            all_txn_rows.extend(transfer_rows)
            print(f"[INFO] Transactions to insert:  {len(all_txn_rows)}")

            batch_size = 5000
            for i in range(0, len(all_txn_rows), batch_size):
                chunk = all_txn_rows[i : i + batch_size]
                extras.execute_values(
                    cur,
                    sql.SQL(
                        "INSERT INTO {}.transactions "
                        "(account_id, transaction_type, amount, transaction_date, description) "
                        "VALUES %s;"
                    ).format(sql.Identifier(FINANCE_SCHEMA)),
                    chunk,
                )

            # Update balances from transaction sums
            cur.execute(
                sql.SQL(
                    "UPDATE {schema}.accounts a "
                    "SET balance = sub.total "
                    "FROM ("
                    "  SELECT account_id, COALESCE(SUM(amount), 0) AS total "
                    "  FROM {schema}.transactions GROUP BY account_id"
                    ") AS sub "
                    "WHERE a.account_id = sub.account_id;"
                ).format(schema=sql.Identifier(FINANCE_SCHEMA))
            )

            # Loans
            loan_rows = generate_loans(customer_ids, account_ids, probability=0.4)
            if loan_rows:
                extras.execute_values(
                    cur,
                    sql.SQL(
                        "INSERT INTO {}.loans "
                        "(customer_id, account_id, principal, interest_rate, term_months, start_date, status) "
                        "VALUES %s;"
                    ).format(sql.Identifier(FINANCE_SCHEMA)),
                    loan_rows,
                )
            print(f"[INFO] Loans inserted:          {len(loan_rows)}")

            # Investments
            inv_rows = generate_investments(customer_ids, account_ids, probability=0.5)
            if inv_rows:
                extras.execute_values(
                    cur,
                    sql.SQL(
                        "INSERT INTO {}.investments "
                        "(customer_id, account_id, investment_type, symbol, quantity, current_value, last_updated) "
                        "VALUES %s;"
                    ).format(sql.Identifier(FINANCE_SCHEMA)),
                    inv_rows,
                )
            print(f"[INFO] Investments inserted:    {len(inv_rows)}")

            # Risk assessments
            risk_rows = generate_risk_assessments(customer_ids)
            extras.execute_values(
                cur,
                sql.SQL(
                    "INSERT INTO {}.risk_assessments "
                    "(customer_id, risk_level, score, assessment_date, notes) "
                    "VALUES %s;"
                ).format(sql.Identifier(FINANCE_SCHEMA)),
                risk_rows,
            )
            print(f"[INFO] Risk assessments:        {len(risk_rows)}")

        conn.commit()
        print("[SUCCESS] All synthetic data committed.")
    except psycopg2.Error as exc:
        conn.rollback()
        print(f"[FATAL] Data population failed: {exc}", file=sys.stderr)
        raise


# =============================================================================
# Validation report
# =============================================================================

def run_validation_report(conn) -> None:
    print("\n" + "=" * 80)
    print("3/4 - Validation & Troubleshooting Report".center(80))
    print("=" * 80)

    with conn.cursor() as cur:
        # Row counts
        print("\n[ROW COUNTS]")
        print("-" * 60)
        tables = ["customers", "accounts", "transactions", "loans", "investments", "risk_assessments"]
        for table in tables:
            cur.execute(
                sql.SQL("SELECT COUNT(*) FROM {}.{};").format(
                    sql.Identifier(FINANCE_SCHEMA), sql.Identifier(table),
                )
            )
            count = cur.fetchone()[0]
            print(f"{table:<20} : {count:>10,}")

        # Account number length distribution
        print("\n[ACCOUNT NUMBER LENGTH DISTRIBUTION]")
        print("-" * 60)
        cur.execute(
            sql.SQL(
                "SELECT LENGTH(account_number)::int AS len, COUNT(*) "
                "FROM {}.accounts GROUP BY len ORDER BY len;"
            ).format(sql.Identifier(FINANCE_SCHEMA))
        )
        for length, cnt in cur.fetchall():
            print(f"{length:>2} digits : {cnt:>4}")

        # Sample customers with SSN
        print("\n[SAMPLE CUSTOMERS WITH SSN]")
        print("-" * 80)
        print(f"{'First Name':<12} {'Last Name':<12} {'SSN':<15} {'Email':<35}")
        print("-" * 80)
        cur.execute(
            sql.SQL(
                "SELECT first_name, last_name, ssn, email "
                "FROM {}.customers ORDER BY customer_id LIMIT 5;"
            ).format(sql.Identifier(FINANCE_SCHEMA))
        )
        for fn, ln, ssn, email in cur.fetchall():
            print(f"{fn:<12} {ln:<12} {ssn:<15} {email:<35}")

        # Sample customers_public view
        print("\n[SAMPLE customers_public VIEW]  (no SSN)")
        print("-" * 100)
        print(f"{'ID':>4} {'First Name':<12} {'Last Name':<12} {'DOB':<12} {'Email':<35}")
        print("-" * 100)
        cur.execute(
            sql.SQL(
                "SELECT customer_id, first_name, last_name, date_of_birth, email "
                "FROM {}.customers_public ORDER BY customer_id LIMIT 5;"
            ).format(sql.Identifier(FINANCE_SCHEMA))
        )
        for cid, fn, ln, dob, email in cur.fetchall():
            print(f"{cid:>4} {fn:<12} {ln:<12} {str(dob):<12} {email:<35}")

        # Sample accounts
        print("\n[SAMPLE ACCOUNTS]")
        print("-" * 120)
        print(f"{'Acct ID':>7} | {'Customer':<25} | {'Type':<12} | {'Status':<8} | {'Balance':>12} | {'Acct #':<18}")
        print("-" * 120)
        cur.execute(
            sql.SQL(
                "SELECT a.account_id, c.first_name || ' ' || c.last_name, "
                "a.account_type, a.status, a.balance, a.account_number "
                "FROM {schema}.accounts a "
                "JOIN {schema}.customers c ON c.customer_id = a.customer_id "
                "ORDER BY a.account_id LIMIT 10;"
            ).format(schema=sql.Identifier(FINANCE_SCHEMA))
        )
        for acct_id, cname, atype, status, bal, acct_num in cur.fetchall():
            print(f"{acct_id:>7} | {cname:<25} | {atype:<12} | {status:<8} | {bal:>12,.2f} | {acct_num:<18}")

        # Reconciliation
        print("\n[RECONCILIATION CHECK]  (balance vs sum of transactions)")
        print("-" * 120)
        cur.execute(
            sql.SQL(
                "SELECT a.account_id, a.account_number, a.balance, "
                "COALESCE(SUM(t.amount), 0) AS txn_sum "
                "FROM {schema}.accounts a "
                "LEFT JOIN {schema}.transactions t ON t.account_id = a.account_id "
                "GROUP BY a.account_id, a.account_number, a.balance "
                "ORDER BY a.account_id LIMIT 5;"
            ).format(schema=sql.Identifier(FINANCE_SCHEMA))
        )
        print(f"{'Acct ID':>7} | {'Acct #':<18} | {'Balance':>12} | {'Txn Sum':>12} | {'Match?':<7}")
        print("-" * 120)
        for acct_id, acct_num, bal, txn_sum in cur.fetchall():
            match = "YES" if bal == txn_sum else "NO"
            print(f"{acct_id:>7} | {acct_num:<18} | {bal:>12,.2f} | {txn_sum:>12,.2f} | {match:<7}")

    print("\n" + "=" * 80)
    print("Seed complete.".center(80))
    print("=" * 80)


# =============================================================================
# Main
# =============================================================================

def main() -> None:
    cfg = parse_args()
    conn = None

    try:
        print("=" * 80)
        print(f"Connecting to {cfg.dbname} at {cfg.host}:{cfg.port}".center(80))
        print("=" * 80)

        conn = connect(cfg.host, cfg.port, cfg.user, cfg.password, cfg.dbname)
        conn.autocommit = False

        deploy_schema(conn)
        populate_data(conn, cfg)
        run_validation_report(conn)

    except Exception as exc:
        print(f"\n[FATAL] {exc}", file=sys.stderr)
        if conn:
            conn.rollback()
        raise
    finally:
        if conn:
            conn.close()
            print("\n[INFO] Connection closed.")


if __name__ == "__main__":
    main()
