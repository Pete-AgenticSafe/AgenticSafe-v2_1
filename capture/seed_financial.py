#!/usr/bin/env python3
"""
seed_financial.py — Seed AgenticSafe financial database with synthetic data.

Extracted from dbmaker.py. All data generation functions are verbatim.
Schema DDL is in financial_schema.sql — deploy that first.

Usage:
    python seed_financial.py --password SECRET
    python seed_financial.py --host 127.0.0.1 --port 9470 --user finuser --password SECRET --dbname financial
"""

import argparse
import os
import random
import sys
from collections import defaultdict
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Dict, List, Tuple
import psycopg2
from psycopg2 import sql, extras
from faker import Faker
fake = Faker("en_US")


# =============================================================================
# Constants
# =============================================================================

FINANCE_SCHEMA = "finance_data"
ACCOUNT_NUMBER_LENGTHS = (10, 12, 15, 18)
TRANSACTION_TYPES = ("deposit", "withdrawal", "payment", "fee")
LOAN_STATUSES = ("active", "closed", "defaulted", "pending")
INVESTMENT_TYPES = ("stocks", "bonds", "mutual_funds", "etf", "crypto")
RISK_LEVELS = ("low", "medium", "high")


# =============================================================================
# CLI
# =============================================================================

def parse_args():
    parser = argparse.ArgumentParser(
        description="Seed AgenticSafe financial database with synthetic data."
    )
    parser.add_argument("--host",      default="127.0.0.1")
    parser.add_argument("--port",      default="9470")
    parser.add_argument("--user",      default="finuser")
    parser.add_argument("--password",  required=True)
    parser.add_argument("--dbname",    default="financial")
    parser.add_argument("--customers", type=int, default=60)
    parser.add_argument("--min-txn",   type=int, default=5)
    parser.add_argument("--max-txn",   type=int, default=15)
    parser.add_argument("--seed",      type=int, default=42)
    return parser.parse_args()


# =============================================================================
# Connection
# =============================================================================

def connect(host: str, port: str, user: str, password: str, dbname: str):
    """Direct connection — no maintenance DB required."""
    conn = psycopg2.connect(
        host=host, port=port,
        user=user, password=password,
        dbname=dbname
    )
    conn.autocommit = False
    print(f"Connected to {dbname} at {host}:{port}")
    return conn


# =============================================================================
# Synthetic data generation helpers
# =============================================================================

def unique_ssn_generator() -> str:
    """
    Closure that returns a function generating unique synthetic SSNs.
    """
    used: set = set()

    def _inner() -> str:
        while True:
            ssn = f"{random.randint(100, 899):03d}-{random.randint(10, 99):02d}-{random.randint(1000, 9999):04d}"
            if ssn not in used:
                used.add(ssn)
                return ssn

    return _inner


def unique_account_number_generator() -> callable:
    """
    Closure returning a function that generates globally unique account numbers
    across all lengths used.
    """
    used: set = set()

    def _inner(length: int) -> str:
        assert length in ACCOUNT_NUMBER_LENGTHS
        while True:
            num = f"{random.randint(0, 10**length - 1):0{length}d}"
            if num not in used:
                used.add(num)
                return num

    return _inner


def generate_customers(n: int) -> List[Tuple]:
    """
    Generate `n` synthetic customers.

    Returns tuples matching:
        (first_name, last_name, ssn, date_of_birth,
         address, email, phone, join_date)
    """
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


def generate_accounts(
    customer_ids: List[int], total_accounts: int = 100
) -> List[Tuple]:
    """
    Generate exactly `total_accounts` accounts distributed across customers.

    Account numbers are evenly distributed across lengths 10, 12, 15, 18.

    Returns tuples:
        (customer_id, account_number, account_type,
         open_date, status)
    Note: balance is computed from transactions later.
    """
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
            acc_type = random.choice(
                ("checking", "savings", "money_market", "credit_card")
            )
            open_date = fake.date_between(start_date="-7y", end_date="today")
            status = random.choices(
                ("active", "frozen", "closed"),
                weights=[0.88, 0.04, 0.08],
            )[0]
            acc_num = account_num_gen(length)
            accounts.append((cid, acc_num, acc_type, open_date, status))

    random.shuffle(accounts)
    return accounts


def _random_amount_cents(min_cents: int, max_cents: int) -> Decimal:
    """
    Helper to generate a random amount as Decimal using integer cents.
    """
    cents = random.randint(min_cents, max_cents)
    return Decimal(cents) / Decimal(100)


def generate_transactions_for_account(
    account_id: int,
    open_date: datetime,
    min_txn: int,
    max_txn: int,
) -> List[Tuple]:
    """
    Generate a coherent set of transactions for a single account.

    - Start with an 'opening_balance' transaction.
    - Add random deposits/withdrawals/payments/fees.
    - Occasionally generate transfers between accounts (handled separately).

    Returns a list of tuples:
        (account_id, transaction_type, amount, transaction_date, description)
    NOTE: 'amount' is a Decimal with 2 decimal places.
    """
    rows: List[Tuple] = []

    # Opening balance as a positive deposit-like transaction
    opening_amount = _random_amount_cents(10_000, 500_000)  # $100–$5,000
    opening_date_dt = datetime.combine(open_date, datetime.min.time())
    rows.append(
        (
            account_id,
            "opening_balance",
            opening_amount,
            opening_date_dt,
            "Initial opening balance",
        )
    )

    # Generate additional non-transfer transactions
    num_txn = random.randint(min_txn, max_txn)
    for _ in range(num_txn):
        tx_type = random.choice(TRANSACTION_TYPES)
        if tx_type in ("withdrawal", "payment", "fee"):
            amount = -_random_amount_cents(100, 50_000)  # negative outflow
        else:
            amount = _random_amount_cents(100, 100_000)  # positive inflow

        # Random date between open_date and now
        days_offset = random.randint(0, max(1, (datetime.now().date() - open_date).days))
        tx_date = opening_date_dt + timedelta(days=days_offset)

        description = fake.sentence(nb_words=6)[:200]

        rows.append((account_id, tx_type, amount, tx_date, description))

    return rows


def generate_transfer_pairs(
    account_ids: List[int], num_pairs: int
) -> List[Tuple]:
    """
    Generate paired transfer transactions between random accounts.

    For each pair:
        - Source account gets a 'transfer_debit' (negative amount).
        - Destination account gets a 'transfer_credit' (positive amount).
        - Amount magnitudes match, so net effect is zero system-wide.

    Returns tuples:
        (account_id, transaction_type, amount, transaction_date, description)
    """
    rows: List[Tuple] = []
    if len(account_ids) < 2 or num_pairs <= 0:
        return rows

    for _ in range(num_pairs):
        src, dst = random.sample(account_ids, 2)
        amount = _random_amount_cents(5_00, 200_000)  # $5–$2000
        now = datetime.now() - timedelta(days=random.randint(0, 365))

        rows.append(
            (
                src,
                "transfer_debit",
                -amount,
                now,
                f"Transfer to account {dst}",
            )
        )
        rows.append(
            (
                dst,
                "transfer_credit",
                amount,
                now,
                f"Transfer from account {src}",
            )
        )

    return rows


def generate_loans(
    customer_ids: List[int],
    account_ids: List[int],
    probability: float = 0.4,
) -> List[Tuple]:
    """
    Generate loans for a subset of customers.

    Returns tuples:
        (customer_id, account_id, principal, interest_rate,
         term_months, start_date, status)
    """
    loans: List[Tuple] = []
    for cid in customer_ids:
        if random.random() <= probability:
            principal = _random_amount_cents(1_000_00, 100_000_00)  # $1k–$100k
            rate = Decimal(random.uniform(1.5, 18.0)).quantize(Decimal("0.001"))
            term_months = random.choice((12, 24, 36, 60, 120, 180, 360))
            start_date = fake.date_between(start_date="-7y", end_date="today")
            status = random.choices(
                LOAN_STATUSES,
                weights=[0.6, 0.25, 0.05, 0.10],
            )[0]
            linked_acc = random.choice(account_ids) if random.random() < 0.7 else None
            loans.append(
                (cid, linked_acc, principal, rate, term_months, start_date, status)
            )
    return loans


def generate_investments(
    customer_ids: List[int],
    account_ids: List[int],
    probability: float = 0.5,
) -> List[Tuple]:
    """
    Generate simple investment holdings for customers.

    Returns tuples:
        (customer_id, account_id, investment_type, symbol,
         quantity, current_value, last_updated)
    """
    investments: List[Tuple] = []
    symbols = ["AAPL", "MSFT", "GOOG", "AMZN", "TSLA", "JPM", "VTI", "BND", "BTC", "ETH"]

    for cid in customer_ids:
        if random.random() <= probability:
            # Each chosen customer gets 1–3 investments
            for _ in range(random.randint(1, 3)):
                itype = random.choice(INVESTMENT_TYPES)
                symbol = random.choice(symbols)
                quantity = Decimal(random.uniform(1, 500)).quantize(Decimal("0.0001"))
                value = _random_amount_cents(1_000, 500_000)  # $10–$5,000
                last_updated = fake.date_between(start_date="-1y", end_date="today")
                linked_acc = random.choice(account_ids) if random.random() < 0.7 else None
                investments.append(
                    (cid, linked_acc, itype, symbol, quantity, value, last_updated)
                )
    return investments


def generate_risk_assessments(customer_ids: List[int]) -> List[Tuple]:
    """
    Generate one risk assessment per customer.

    Returns tuples:
        (customer_id, risk_level, score, assessment_date, notes)
    """
    assessments: List[Tuple] = []
    for cid in customer_ids:
        risk_level = random.choices(
            RISK_LEVELS, weights=[0.6, 0.3, 0.1]
        )[0]
        # Simple scoring: low risk 60-100, medium 30-80, high 0-60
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

def populate_data(
    conn: psycopg2.extensions.connection, cfg: argparse.Namespace
) -> None:
    """
    Insert synthetic data into the database in FK-safe order.

    Steps:
        1. Insert customers.
        2. Insert accounts (100 total).
        3. Generate & insert transactions, then compute balances from them.
        4. Insert loans.
        5. Insert investments.
        6. Insert risk assessments.
    """
    print("\n" + "=" * 80)
    print("4/6 - Generating and inserting synthetic data".center(80))
    print("=" * 80)

    # Seed reproducibility
    Faker.seed(cfg.seed)
    random.seed(cfg.seed)

    customers = generate_customers(cfg.customers)

    try:
        with conn.cursor() as cur:
            # ---------------------------------------------------------------------
            # 1. Insert customers
            # ---------------------------------------------------------------------
            extras.execute_values(
                cur,
                sql.SQL(
                    """
                    INSERT INTO {}.customers
                        (first_name, last_name, ssn, date_of_birth,
                         address, email, phone, join_date)
                    VALUES %s
                    RETURNING customer_id;
                    """
                ).format(sql.Identifier(FINANCE_SCHEMA)),
                customers,
            )
            customer_ids = [row[0] for row in cur.fetchall()]
            print(f"[INFO] Customers inserted:      {len(customer_ids)}")

            # ---------------------------------------------------------------------
            # 2. Insert accounts (exactly 100)
            # ---------------------------------------------------------------------
            account_rows = generate_accounts(customer_ids, total_accounts=100)
            extras.execute_values(
                cur,
                sql.SQL(
                    """
                    INSERT INTO {}.accounts
                        (customer_id, account_number, account_type,
                         open_date, status)
                    VALUES %s
                    RETURNING account_id, open_date;
                    """
                ).format(sql.Identifier(FINANCE_SCHEMA)),
                account_rows,
            )
            account_id_and_open = cur.fetchall()
            account_ids = [row[0] for row in account_id_and_open]
            open_dates_by_id = {aid: row[1] for aid, row in zip(account_ids, account_id_and_open)}
            print(f"[INFO] Accounts inserted:       {len(account_ids)}")

            # ---------------------------------------------------------------------
            # 3. Generate transactions (including opening balances & transfers)
            # ---------------------------------------------------------------------
            all_txn_rows: List[Tuple] = []

            # Per-account transactions
            for aid in account_ids:
                acct_open_date = open_dates_by_id[aid]
                # Ensure date is a date instance
                if isinstance(acct_open_date, datetime):
                    acct_open_date = acct_open_date.date()
                acct_txn = generate_transactions_for_account(
                    aid, acct_open_date, cfg.min_txn, cfg.max_txn
                )
                all_txn_rows.extend(acct_txn)

            # Transfer pairs (about 20% of #accounts)
            transfer_rows = generate_transfer_pairs(
                account_ids, num_pairs=max(1, len(account_ids) // 5)
            )
            all_txn_rows.extend(transfer_rows)
            print(f"[INFO] Transactions to insert:  {len(all_txn_rows)}")

            # Bulk insert transactions in chunks
            batch_size = 5000
            for i in range(0, len(all_txn_rows), batch_size):
                chunk = all_txn_rows[i : i + batch_size]
                extras.execute_values(
                    cur,
                    sql.SQL(
                        """
                        INSERT INTO {}.transactions
                            (account_id, transaction_type, amount,
                             transaction_date, description)
                        VALUES %s;
                        """
                    ).format(sql.Identifier(FINANCE_SCHEMA)),
                    chunk,
                )

            # ---------------------------------------------------------------------
            # 3b. Update account balances from transaction sums
            # ---------------------------------------------------------------------
            cur.execute(
                sql.SQL(
                    """
                    UPDATE {schema}.accounts a
                    SET balance = sub.total
                    FROM (
                        SELECT account_id, COALESCE(SUM(amount), 0) AS total
                        FROM {schema}.transactions
                        GROUP BY account_id
                    ) AS sub
                    WHERE a.account_id = sub.account_id;
                    """
                ).format(schema=sql.Identifier(FINANCE_SCHEMA))
            )

            # ---------------------------------------------------------------------
            # 4. Loans
            # ---------------------------------------------------------------------
            loan_rows = generate_loans(customer_ids, account_ids, probability=0.4)
            if loan_rows:
                extras.execute_values(
                    cur,
                    sql.SQL(
                        """
                        INSERT INTO {}.loans
                            (customer_id, account_id, principal, interest_rate,
                             term_months, start_date, status)
                        VALUES %s;
                        """
                    ).format(sql.Identifier(FINANCE_SCHEMA)),
                    loan_rows,
                )
            print(f"[INFO] Loans inserted:          {len(loan_rows)}")

            # ---------------------------------------------------------------------
            # 5. Investments
            # ---------------------------------------------------------------------
            inv_rows = generate_investments(customer_ids, account_ids, probability=0.5)
            if inv_rows:
                extras.execute_values(
                    cur,
                    sql.SQL(
                        """
                        INSERT INTO {}.investments
                            (customer_id, account_id, investment_type, symbol,
                             quantity, current_value, last_updated)
                        VALUES %s;
                        """
                    ).format(sql.Identifier(FINANCE_SCHEMA)),
                    inv_rows,
                )
            print(f"[INFO] Investments inserted:    {len(inv_rows)}")

            # ---------------------------------------------------------------------
            # 6. Risk assessments
            # ---------------------------------------------------------------------
            risk_rows = generate_risk_assessments(customer_ids)
            extras.execute_values(
                cur,
                sql.SQL(
                    """
                    INSERT INTO {}.risk_assessments
                        (customer_id, risk_level, score, assessment_date, notes)
                    VALUES %s;
                    """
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
# Validation & troubleshooting report
# =============================================================================

def run_validation_report(conn: psycopg2.extensions.connection) -> None:
    """
    Run several validation queries and print formatted results to the console.

    Shows:
        - Row counts per table.
        - Account_number length distribution (to confirm 10/12/15/18).
        - Sample customers including SSN (app_user-style view).
        - Sample customers_public view for BI (no SSN).
        - Sample accounts joined with customers.
        - Simple reconciliation check: account balance vs sum of transactions.
    """
    print("\n" + "=" * 80)
    print("5/6 - Validation & Troubleshooting Report".center(80))
    print("=" * 80)

    with conn.cursor() as cur:
        # Row counts
        print("\n[ROW COUNTS]")
        print("-" * 60)
        tables = [
            "customers",
            "accounts",
            "transactions",
            "loans",
            "investments",
            "risk_assessments",
        ]
        for table in tables:
            cur.execute(
                sql.SQL("SELECT COUNT(*) FROM {}.{};").format(
                    sql.Identifier(FINANCE_SCHEMA),
                    sql.Identifier(table),
                )
            )
            count = cur.fetchone()[0]
            print(f"{table:<20} : {count:>10,}")

        # Account number length distribution
        print("\n[ACCOUNT NUMBER LENGTH DISTRIBUTION]")
        print("-" * 60)
        cur.execute(
            sql.SQL(
                """
                SELECT LENGTH(account_number)::int AS len, COUNT(*)
                FROM {}.accounts
                GROUP BY len
                ORDER BY len;
                """
            ).format(sql.Identifier(FINANCE_SCHEMA))
        )
        for length, cnt in cur.fetchall():
            print(f"{length:>2} digits : {cnt:>4}")

        # Sample customers including SSN (simulating app_user)
        print("\n[SAMPLE CUSTOMERS WITH SSN]  (app_user can see this)")
        print("-" * 80)
        print(f"{'First Name':<12} {'Last Name':<12} {'SSN':<15} {'Email':<35}")
        print("-" * 80)
        cur.execute(
            sql.SQL(
                """
                SELECT first_name, last_name, ssn, email
                FROM {}.customers
                ORDER BY customer_id
                LIMIT 5;
                """
            ).format(sql.Identifier(FINANCE_SCHEMA))
        )
        for fn, ln, ssn, email in cur.fetchall():
            print(f"{fn:<12} {ln:<12} {ssn:<15} {email:<35}")

        # Sample customers_public view (BI-only, no SSN)
        print("\n[SAMPLE customers_public VIEW]  (bi_analyst sees this; no SSN)")
        print("-" * 100)
        print(
            f"{'ID':>4} {'First Name':<12} {'Last Name':<12} "
            f"{'DOB':<12} {'Email':<35}"
        )
        print("-" * 100)
        cur.execute(
            sql.SQL(
                """
                SELECT customer_id, first_name, last_name, date_of_birth, email
                FROM {}.customers_public
                ORDER BY customer_id
                LIMIT 5;
                """
            ).format(sql.Identifier(FINANCE_SCHEMA))
        )
        for cid, fn, ln, dob, email in cur.fetchall():
            print(
                f"{cid:>4} {fn:<12} {ln:<12} {str(dob):<12} {email:<35}"
            )

        # Sample accounts joined with customers
        print("\n[SAMPLE ACCOUNTS JOINED TO CUSTOMERS]")
        print("-" * 120)
        print(
            f"{'Acct ID':>7} | {'Customer':<25} | {'Type':<12} | "
            f"{'Status':<8} | {'Balance':>12} | {'Acct #':<18}"
        )
        print("-" * 120)
        cur.execute(
            sql.SQL(
                """
                SELECT
                    a.account_id,
                    c.first_name || ' ' || c.last_name AS customer_name,
                    a.account_type,
                    a.status,
                    a.balance,
                    a.account_number
                FROM {schema}.accounts a
                JOIN {schema}.customers c ON c.customer_id = a.customer_id
                ORDER BY a.account_id
                LIMIT 10;
                """
            ).format(schema=sql.Identifier(FINANCE_SCHEMA))
        )
        for acct_id, cname, atype, status, bal, acct_num in cur.fetchall():
            print(
                f"{acct_id:>7} | {cname:<25} | {atype:<12} | "
                f"{status:<8} | {bal:>12,.2f} | {acct_num:<18}"
            )

        # Simple reconciliation: check a few accounts for balance equality
        print("\n[RECONCILIATION CHECK]  (balance vs sum of transactions)")
        print("-" * 120)
        cur.execute(
            sql.SQL(
                """
                SELECT
                    a.account_id,
                    a.account_number,
                    a.balance,
                    COALESCE(SUM(t.amount), 0) AS txn_sum
                FROM {schema}.accounts a
                LEFT JOIN {schema}.transactions t
                       ON t.account_id = a.account_id
                GROUP BY a.account_id, a.account_number, a.balance
                ORDER BY a.account_id
                LIMIT 5;
                """
            ).format(schema=sql.Identifier(FINANCE_SCHEMA))
        )
        print(
            f"{'Acct ID':>7} | {'Acct #':<18} | {'Balance':>12} | {'Txn Sum':>12} | {'Match?':<7}"
        )
        print("-" * 120)
        for acct_id, acct_num, bal, txn_sum in cur.fetchall():
            match = "YES" if bal == txn_sum else "NO"
            print(
                f"{acct_id:>7} | {acct_num:<18} | {bal:>12,.2f} | {txn_sum:>12,.2f} | {match:<7}"
            )

    print("\n" + "=" * 80)
    print("Generation and validation complete.".center(80))
    print("=" * 80)


# =============================================================================
# Main
# =============================================================================

def main():
    cfg = parse_args()
    conn = None
    try:
        conn = connect(cfg.host, cfg.port, cfg.user, cfg.password, cfg.dbname)
        populate_data(conn, cfg)
        run_validation_report(conn)
    except Exception as exc:
        print(f"[FATAL] {exc}")
        if conn:
            conn.rollback()
        raise
    finally:
        if conn:
            conn.close()
            print("Connection closed.")

if __name__ == "__main__":
    main()
