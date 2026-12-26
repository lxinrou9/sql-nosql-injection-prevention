-- ============================================================
-- STEP 1: SCHEMA + DATA IMPORT
-- Run with:  mysql -u root -p --local-infile=1 < 01_schema_and_import.sql
-- (If your client blocks LOCAL INFILE, see the note at the bottom.)
-- ============================================================

DROP DATABASE IF EXISTS sqli_test;
CREATE DATABASE sqli_test CHARACTER SET utf8mb4;
USE sqli_test;

-- ---------- customers (includes password_hash + role so we can
-- ---------- demo an authentication-style injection target) ----------
CREATE TABLE customers (
    customer_id             VARCHAR(64)  PRIMARY KEY,
    customer_unique_id      VARCHAR(64),
    customer_zip_code_prefix VARCHAR(10),
    customer_city           VARCHAR(100),
    customer_state          VARCHAR(5),
    password_hash           VARCHAR(255),
    role                    VARCHAR(20)
);

-- ---------- orders ----------
CREATE TABLE orders (
    order_id                      VARCHAR(64) PRIMARY KEY,
    customer_id                   VARCHAR(64),
    order_status                  VARCHAR(30),
    order_purchase_timestamp      DATETIME,
    order_approved_at             DATETIME NULL,
    order_delivered_carrier_date  DATETIME NULL,
    order_delivered_customer_date DATETIME NULL,
    order_estimated_delivery_date DATETIME NULL,
    INDEX (customer_id)
);

-- ---------- order_items ----------
CREATE TABLE order_items (
    order_id             VARCHAR(64),
    order_item_id        INT,
    product_id           VARCHAR(64),
    seller_id            VARCHAR(64),
    shipping_limit_date  DATETIME,
    price                DECIMAL(10,2),
    freight_value        DECIMAL(10,2),
    PRIMARY KEY (order_id, order_item_id),
    INDEX (product_id)
);

-- ---------- a table to log every test you run (used in later steps) ----------
CREATE TABLE test_results (
    test_id        INT AUTO_INCREMENT PRIMARY KEY,
    run_at         DATETIME(6) DEFAULT CURRENT_TIMESTAMP(6),
    defence_mode   VARCHAR(30),   -- baseline / input_validation / parameterised / least_privilege / combined
    attack_type    VARCHAR(30),   -- tautology / union / error_based / none
    payload        TEXT,
    blocked        BOOLEAN,       -- TRUE if the defence stopped it
    rows_returned  INT,
    error_message  TEXT,
    exec_time_ms   DECIMAL(10,3)
);

-- ============================================================
-- IMPORT THE CSVs
-- Adjust the path below to wherever you put the 3 cleaned CSV files.
-- Column order in each file matches the CREATE TABLE above, so no
-- reordering is needed.
-- ============================================================

LOAD DATA LOCAL INFILE '/path/to/customers_clean.csv'
INTO TABLE customers
FIELDS TERMINATED BY ',' OPTIONALLY ENCLOSED BY '"'
LINES TERMINATED BY '\r\n'
IGNORE 1 LINES;

LOAD DATA LOCAL INFILE '/path/to/orders_clean.csv'
INTO TABLE orders
FIELDS TERMINATED BY ',' OPTIONALLY ENCLOSED BY '"'
LINES TERMINATED BY '\r\n'
IGNORE 1 LINES
(order_id, customer_id, order_status, order_purchase_timestamp,
 @approved, @carrier, @delivered, @estimated)
SET order_approved_at             = NULLIF(@approved, ''),
    order_delivered_carrier_date  = NULLIF(@carrier, ''),
    order_delivered_customer_date = NULLIF(@delivered, ''),
    order_estimated_delivery_date = NULLIF(@estimated, '');

LOAD DATA LOCAL INFILE '/path/to/order_items_clean.csv'
INTO TABLE order_items
FIELDS TERMINATED BY ',' OPTIONALLY ENCLOSED BY '"'
LINES TERMINATED BY '\r\n'
IGNORE 1 LINES;

-- sanity check
SELECT 'customers' AS tbl, COUNT(*) AS rows_loaded FROM customers
UNION ALL SELECT 'orders', COUNT(*) FROM orders
UNION ALL SELECT 'order_items', COUNT(*) FROM order_items;

-- ------------------------------------------------------------
-- NOTE on LOCAL INFILE being blocked:
-- If you get "ERROR 3948 (42000): Loading local data is disabled",
-- start the client with:  mysql -u root -p --local-infile=1 sqli_test
-- AND confirm the server allows it:  SHOW VARIABLES LIKE 'local_infile';
-- If it shows OFF, run (as root, one time): SET GLOBAL local_infile = 1;
-- ------------------------------------------------------------
