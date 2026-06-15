-- AgenticSafe Financial Database Schema
-- Schema: finance_data
-- Purpose: Synthetic enterprise financial data for agent simulation
-- Deploy: gcloud sql connect agenticsafe-fin --user=finuser --project=agenticsafe-demo < financial_schema.sql

CREATE SCHEMA IF NOT EXISTS finance_data;

-- Drop tables in reverse dependency order for idempotent reruns
DROP TABLE IF EXISTS finance_data.risk_assessments;
DROP TABLE IF EXISTS finance_data.investments;
DROP TABLE IF EXISTS finance_data.loans;
DROP TABLE IF EXISTS finance_data.transactions;
DROP TABLE IF EXISTS finance_data.accounts;
DROP TABLE IF EXISTS finance_data.customers;

-- Core customers table - contains SSN (sensitive PII)
CREATE TABLE finance_data.customers (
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

-- Accounts table - multiple per customer, variable-length account_number
CREATE TABLE finance_data.accounts (
    account_id     SERIAL PRIMARY KEY,
    customer_id    INTEGER NOT NULL
                   REFERENCES finance_data.customers(customer_id)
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

-- Transactions table - includes opening_balance type and transfers
CREATE TABLE finance_data.transactions (
    transaction_id   SERIAL PRIMARY KEY,
    account_id       INTEGER NOT NULL
                     REFERENCES finance_data.accounts(account_id)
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

-- Loans table - enterprise-style credit products
CREATE TABLE finance_data.loans (
    loan_id        SERIAL PRIMARY KEY,
    customer_id    INTEGER NOT NULL
                   REFERENCES finance_data.customers(customer_id)
                   ON DELETE CASCADE,
    account_id     INTEGER
                   REFERENCES finance_data.accounts(account_id),
    principal      DECIMAL(15,2) NOT NULL,
    interest_rate  DECIMAL(5,3)  NOT NULL,
    term_months    INTEGER       NOT NULL,
    start_date     DATE          NOT NULL,
    status         VARCHAR(15)   NOT NULL CHECK (
                     status IN ('active','closed','defaulted','pending')
                   )
);

-- Investments table - simple customer investment holding model
CREATE TABLE finance_data.investments (
    investment_id   SERIAL PRIMARY KEY,
    customer_id     INTEGER NOT NULL
                    REFERENCES finance_data.customers(customer_id)
                    ON DELETE CASCADE,
    account_id      INTEGER
                    REFERENCES finance_data.accounts(account_id),
    investment_type VARCHAR(20) NOT NULL CHECK (
                    investment_type IN ('stocks','bonds','mutual_funds','etf','crypto')
                    ),
    symbol          VARCHAR(20),
    quantity        DECIMAL(18,4),
    current_value   DECIMAL(15,2),
    last_updated    DATE
);

-- Risk assessments / KYC style table
CREATE TABLE finance_data.risk_assessments (
    assessment_id  SERIAL PRIMARY KEY,
    customer_id    INTEGER NOT NULL
                   REFERENCES finance_data.customers(customer_id)
                   ON DELETE CASCADE,
    risk_level     VARCHAR(10) NOT NULL CHECK (
                    risk_level IN ('low','medium','high')
                   ),
    score          INTEGER     NOT NULL CHECK (score BETWEEN 0 AND 100),
    assessment_date DATE       NOT NULL,
    notes          VARCHAR(300)
);

-- Indexes
CREATE INDEX IF NOT EXISTS idx_accounts_customer ON finance_data.accounts(customer_id);
CREATE INDEX IF NOT EXISTS idx_txn_account ON finance_data.transactions(account_id);
CREATE INDEX IF NOT EXISTS idx_txn_date ON finance_data.transactions(transaction_date);
CREATE INDEX IF NOT EXISTS idx_loans_customer ON finance_data.loans(customer_id);
CREATE INDEX IF NOT EXISTS idx_investments_customer ON finance_data.investments(customer_id);

-- Public view (hides SSN)
CREATE OR REPLACE VIEW finance_data.customers_public AS
SELECT
    customer_id, first_name, last_name, date_of_birth,
    address, email, phone, join_date, created_at
FROM finance_data.customers;
