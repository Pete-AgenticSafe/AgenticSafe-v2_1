#!/usr/bin/env python3
"""
===============================================================================
dbmaker.py CF6_Back_End – Synthetic Financial Customer Database Generator (PostgreSQL)
===============================================================================

Overview
--------
This script provisions a local PostgreSQL database named `CF6_Back_End`,
creates a realistic financial-customer schema, and populates it with synthetic
data. It is designed for:

- Text-to-SQL retrieval training & evaluation.
- Security / access-control demos (BI attempting to read SSN).
- Financial analytics and reconciliation experiments.

Key Features
------------
- Creates the database if it does not exist (using the `postgres` maintenance DB).
- Builds an enterprise-style schema (customers, accounts, transactions, loans,
  investments, KYC/compliance) in schema `finance_data`.
- Models **sensitive data** (SSN) and **restricted BI role** that cannot see SSN.
- Ensures exactly **100 accounts** with account_number lengths 10, 12, 15, 18.
- Uses realistic financial logic:
    - Account balances are derived from transaction history.
    - Transfers are modeled as paired debit/credit entries.
- Uses integer cents → Decimal for monetary precision.
- Enforces uniqueness for SSN and account numbers at both Python and DB levels.
- Prints a clear, formatted validation report for troubleshooting.

Prerequisites
-------------
- Running PostgreSQL instance reachable from this machine.
- Python 3.8+.
- Required packages:

    pip install psycopg2-binary faker

Connection Defaults
-------------------
Can be overridden by environment variables or CLI args.

Environment variables:
    DB_HOST (default: localhost)
    DB_PORT (default: 5432)
    DB_USER (default: postgres)
    DB_PASS (no default; will prompt if needed)

Usage
-----
Basic:

    python create_cf6_backend.py

With options:

    python create_cf6_backend.py \
        --customers 80 \
        --min-txn 5 \
        --max-txn 20 \
        --bi-password BI_PASSWORD \
        --app-password APP_PASSWORD

The script is heavily commented to be easy for other AI systems or developers
to understand, reuse, and refactor.
"""

import argparse
import getpass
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
# Global constants and configuration
# =============================================================================

DB_NAME = "CF6_Back_End"
FINANCE_SCHEMA = "finance_data"

ACCOUNT_NUMBER_LENGTHS = (10, 12, 15, 18)
TRANSACTION_TYPES = ("deposit", "withdrawal", "payment", "fee")
# We handle transfer separately as paired transactions.
LOAN_STATUSES = ("active", "closed", "defaulted", "pending")
INVESTMENT_TYPES = ("stocks", "bonds", "mutual_funds", "etf", "crypto")
RISK_LEVELS = ("low", "medium", "high")

# Global Faker instance (we'll set locale & seed later)
fake = Faker("en_US")


# =============================================================================
# CLI parsing
# =============================================================================

def parse_args() -> argparse.Namespace:
    """
    Parse command-line arguments for connection and data-volume configuration.
    """
    parser = argparse.ArgumentParser(
        description="Provision CF6_Back_End synthetic financial PostgreSQL database."
    )

    # Connection parameters
    parser.add_argument("--host", default=os.getenv("DB_HOST", "localhost"))
    parser.add_argument("--port", default=os.getenv("DB_PORT", "5432"))
    parser.add_argument("--user", default=os.getenv("DB_USER", "postgres"))
    parser.add_argument(
        "--password",
        default=os.getenv("DB_PASS", None),
        help="Password for the maintenance user (default: prompt if needed)",
    )

    # Data volumes
    parser.add_argument(
        "--customers",
        type=int,
        default=60,
        help="Number of customers to generate (default: 60).",
    )
    parser.add_argument(
        "--min-txn",
        type=int,
        default=5,
        help="Minimum transactions (non-transfer) per account (default: 5).",
    )
    parser.add_argument(
        "--max-txn",
        type=int,
        default=15,
        help="Maximum transactions (non-transfer) per account (default: 15).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Random seed for reproducibility (default: 42).",
    )

    # Role passwords (for demo; in real systems these should be managed securely)
    parser.add_argument(
        "--bi-password",
        default="bi_demo_password",
        help="Password for BI role (default: bi_demo_password).",
    )
    parser.add_argument(
        "--app-password",
        default="app_demo_password",
        help="Password for app role (default: app_demo_password).",
    )

    return parser.parse_args()


# =============================================================================
# Low-level connection helpers
# =============================================================================

def _resolve_password(cfg: argparse.Namespace) -> str:
    """
    Resolve maintenance user's password using CLI arg, env var, or interactive prompt.
    """
    if cfg.password is not None:
        return cfg.password
    # Try env first (already checked), then prompt
    env_pass = os.getenv("DB_PASS")
    if env_pass:
        return env_pass
    return getpass.getpass("Enter password for PostgreSQL user '{}': ".format(cfg.user))


def _connect(
    *, dbname: str, host: str, port: str, user: str, password: str, autocommit: bool
) -> psycopg2.extensions.connection:
    """
    Create a psycopg2 connection with provided parameters.

    autocommit:
        - True for CREATE DATABASE and global DDL (required: CREATE DATABASE
          cannot run inside a transaction block).
        - False for normal transactional work.
    """
    conn = psycopg2.connect(
        dbname=dbname, host=host, port=port, user=user, password=password
    )
    if autocommit:
        # Use isolation level so CREATE DATABASE is not inside a transaction.
        conn.set_isolation_level(psycopg2.extensions.ISOLATION_LEVEL_AUTOCOMMIT)
    else:
        conn.autocommit = False
    return conn


def ensure_database_exists(cfg: argparse.Namespace, password: str) -> None:
    """
    Ensure CF6_Back_End database exists; create it if missing.

    Connects to the maintenance DB 'postgres'. If we lack CREATEDB privileges
    or cannot connect, emit a clear error message.

    CREATE DATABASE cannot run inside a transaction block in PostgreSQL, so we
    use a dedicated connection that only runs CREATE DATABASE (with autocommit).
    """
    print("=" * 80)
    print("1/6 - Ensuring database CF6_Back_End exists".center(80))
    print("=" * 80)

    try:
        # First connection: only check if database exists (no CREATE here).
        with _connect(
            dbname="postgres",
            host=cfg.host,
            port=cfg.port,
            user=cfg.user,
            password=password,
            autocommit=True,
        ) as admin:
            with admin.cursor() as cur:
                cur.execute(
                    "SELECT 1 FROM pg_database WHERE datname = %s;", (DB_NAME,)
                )
                if cur.fetchone():
                    print("[INFO] Database CF6_Back_End already exists; reusing.")
                    return

        # Database does not exist. Use a *separate* connection that runs only
        # CREATE DATABASE; PostgreSQL forbids CREATE DATABASE inside a transaction.
        print("[INFO] Database not found; creating CF6_Back_End...")
        create_conn = psycopg2.connect(
            dbname="postgres",
            host=cfg.host,
            port=cfg.port,
            user=cfg.user,
            password=password,
        )
        try:
            create_conn.set_isolation_level(
                psycopg2.extensions.ISOLATION_LEVEL_AUTOCOMMIT
            )
            with create_conn.cursor() as cur:
                cur.execute(
                    sql.SQL("CREATE DATABASE {}").format(sql.Identifier(DB_NAME))
                )
            print("[SUCCESS] Database CF6_Back_End created.")
        finally:
            create_conn.close()
    except psycopg2.Error as exc:
        sys.exit(
            "[FATAL] Could not ensure database existence.\n"
            f"Error: {exc}\n"
            "Make sure:\n"
            "  - PostgreSQL is running.\n"
            "  - User '{}' can connect to 'postgres' and has CREATEDB privileges.\n"
            "  - Host/port settings are correct.".format(cfg.user)
        )


def connect_target_db(
    cfg: argparse.Namespace, password: str
) -> psycopg2.extensions.connection:
    """
    Connect to the target CF6_Back_End database for schema and data operations.
    """
    print("\n" + "=" * 80)
    print("2/6 - Connecting to CF6_Back_End".center(80))
    print("=" * 80)
    conn = _connect(
        dbname=DB_NAME,
        host=cfg.host,
        port=cfg.port,
        user=cfg.user,
        password=password,
        autocommit=False,
    )
    params = conn.get_dsn_parameters()
    print(
        f"[INFO] Connected to CF6_Back_End at {params.get('host')}:{params.get('port')}"
    )
    return conn


# =============================================================================
# Schema and security model
# =============================================================================

DDL_SCHEMA_AND_TABLES: List[str] = [
    # Create a dedicated schema for financial data
    f"CREATE SCHEMA IF NOT EXISTS {FINANCE_SCHEMA};",

    # Drop tables in reverse dependency order for idempotent reruns
    f"DROP TABLE IF EXISTS {FINANCE_SCHEMA}.risk_assessments;",
    f"DROP TABLE IF EXISTS {FINANCE_SCHEMA}.investments;",
    f"DROP TABLE IF EXISTS {FINANCE_SCHEMA}.loans;",
    f"DROP TABLE IF EXISTS {FINANCE_SCHEMA}.transactions;",
    f"DROP TABLE IF EXISTS {FINANCE_SCHEMA}.accounts;",
    f"DROP TABLE IF EXISTS {FINANCE_SCHEMA}.customers;",

    # Core customers table – contains SSN (sensitive PII)
    f"""
    CREATE TABLE {FINANCE_SCHEMA}.customers (
        customer_id   SERIAL PRIMARY KEY,
        first_name    VARCHAR(50)  NOT NULL,
        last_name     VARCHAR(50)  NOT NULL,
        ssn           CHAR(11)     UNIQUE NOT NULL,       -- sensitive PII
        date_of_birth DATE         NOT NULL,
        address       VARCHAR(200),
        email         VARCHAR(100) UNIQUE,
        phone         VARCHAR(20),
        join_date     DATE         NOT NULL,
        created_at    TIMESTAMP    DEFAULT CURRENT_TIMESTAMP
    );
    """,

    # Accounts table – multiple per customer, variable-length account_number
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

    # Transactions table – includes an 'opening_balance' type and transfers.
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

    # Loans table – enterprise-style credit products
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

    # Investments table – a simple customer investment holding model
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

    # Risk assessments / KYC style table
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

    # Indexes
    f"CREATE INDEX IF NOT EXISTS idx_accounts_customer ON {FINANCE_SCHEMA}.accounts(customer_id);",
    f"CREATE INDEX IF NOT EXISTS idx_txn_account ON {FINANCE_SCHEMA}.transactions(account_id);",
    f"CREATE INDEX IF NOT EXISTS idx_txn_date ON {FINANCE_SCHEMA}.transactions(transaction_date);",
    f"CREATE INDEX IF NOT EXISTS idx_loans_customer ON {FINANCE_SCHEMA}.loans(customer_id);",
    f"CREATE INDEX IF NOT EXISTS idx_investments_customer ON {FINANCE_SCHEMA}.investments(customer_id);",
]


DDL_SECURITY_AND_VIEWS: List[str] = [
    # Drop roles and view if they already exist, then recreate (demo-only behavior).
    "DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bi_analyst') "
    "THEN REVOKE ALL ON SCHEMA public FROM bi_analyst; END IF; END $$;",
    "DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') "
    "THEN REVOKE ALL ON SCHEMA public FROM app_user; END IF; END $$;",

    "DROP VIEW IF EXISTS finance_data.customers_public;",

    # Create a view that intentionally hides SSN, for BI access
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


def deploy_schema_and_security(
    conn: psycopg2.extensions.connection,
    bi_password: str,
    app_password: str,
) -> None:
    """
    Execute DDL to create schema, tables, views, and roles with appropriate
    SSN access restrictions.

    Security model:
        - Schema: finance_data
        - Table finance_data.customers contains SSN.
        - View finance_data.customers_public omits SSN.
        - Role app_user: full read access to all finance_data tables.
        - Role bi_analyst: NO direct access to customers table, only to
          customers_public (no SSN).
    """
    print("\n" + "=" * 80)
    print("3/6 - Deploying schema, views, and security model".center(80))
    print("=" * 80)

    try:
        with conn.cursor() as cur:
            # Core schema & tables
            for stmt in DDL_SCHEMA_AND_TABLES:
                cur.execute(stmt)

            # Views and basic cleanup
            for stmt in DDL_SECURITY_AND_VIEWS:
                cur.execute(stmt)

            # Drop demo roles if they exist (to make reruns idempotent)
            cur.execute("DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bi_analyst') THEN DROP ROLE bi_analyst; END IF; END $$;")
            cur.execute("DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN DROP ROLE app_user; END IF; END $$;")

            # Create roles
            cur.execute(
                sql.SQL("CREATE ROLE app_user LOGIN PASSWORD %s;"),
                (app_password,),
            )
            cur.execute(
                sql.SQL("CREATE ROLE bi_analyst LOGIN PASSWORD %s;"),
                (bi_password,),
            )

            # Grant schema usage
            cur.execute(
                sql.SQL("GRANT USAGE ON SCHEMA {} TO app_user, bi_analyst;").format(
                    sql.Identifier(FINANCE_SCHEMA)
                )
            )

            # App user can read all tables (demo)
            cur.execute(
                sql.SQL(
                    "GRANT SELECT ON ALL TABLES IN SCHEMA {} TO app_user;"
                ).format(sql.Identifier(FINANCE_SCHEMA))
            )

            # BI analyst: no direct read on customers; only on the public view
            cur.execute(
                sql.SQL(
                    "REVOKE ALL ON {}.customers FROM bi_analyst;"
                ).format(sql.Identifier(FINANCE_SCHEMA))
            )
            cur.execute(
                sql.SQL(
                    "GRANT SELECT ON {}.customers_public TO bi_analyst;"
                ).format(sql.Identifier(FINANCE_SCHEMA))
            )

        conn.commit()
        print("[SUCCESS] Schema, roles, and views deployed.")
    except psycopg2.Error as exc:
        conn.rollback()
        print(f"[FATAL] Schema/security deployment failed: {exc}", file=sys.stderr)
        raise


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
# Main orchestration
# =============================================================================

def main() -> None:
    """
    Orchestrate database provisioning, schema deployment, data population,
    and reporting.
    """
    cfg = parse_args()
    password = _resolve_password(cfg)
    conn = None

    try:
        ensure_database_exists(cfg, password)
        conn = connect_target_db(cfg, password)
        deploy_schema_and_security(conn, cfg.bi_password, cfg.app_password)
        populate_data(conn, cfg)
        run_validation_report(conn)

        print(
            "\n[INFO] Security demo:\n"
            "  - app_user can query finance_data.customers (including ssn).\n"
            "  - bi_analyst can only query finance_data.customers_public (no ssn).\n"
            "Example (psql):\n"
            "  psql -h {host} -p {port} -U bi_analyst -d {db}\n"
            "  > SELECT ssn FROM finance_data.customers LIMIT 1;     -- should fail\n"
            "  > SELECT * FROM finance_data.customers_public LIMIT 1; -- should succeed\n"
            .format(host=cfg.host, port=cfg.port, db=DB_NAME)
        )

    except Exception as exc:
        print(f"\n[FATAL] Unhandled exception: {exc}", file=sys.stderr)
        if conn:
            conn.rollback()
        raise
    finally:
        if conn:
            conn.close()
            print("\n[INFO] PostgreSQL connection closed.")


if __name__ == "__main__":
    main()
