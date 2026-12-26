-- ============================================================
-- STEP 4: RUN THE THREE ATTACKS AGAINST EVERY DEFENCE
--
-- This script is split into two parts:
--   PART A runs entirely as the normal (root) connection.
--   PART B requires a SEPARATE connection as 'app_lowpriv' for the
--          least-privilege test, then switches back to root to log it.
--
-- *** IMPORTANT: this file deliberately TRIGGERS a real SQL error
-- (the error-based attack) on purpose. The mysql client's default
-- behaviour is to ABORT the rest of the script the moment any
-- statement errors — so running this file as a plain batch script
-- or with `source` will silently stop partway through and never
-- reach the error-based tests or the final summary query.
--
-- To run PART A as ONE continuous command, add --force (-f), which
-- tells the client "keep going after an error, I expect this one":
--   mysql -u root -p --force sqli_test < 04_attack_tests.sql
-- or, inside an interactive session started with `mysql -f ...`:
--   source 04_attack_tests.sql
--
-- For the screenshot walkthrough below (one CALL at a time, by hand),
-- --force is NOT needed: typing commands interactively one by one
-- never aborts the session, each error just prints and returns you
-- to the prompt. ***
--
-- Before running PART A interactively for your evidence, start
-- session logging:
--   mysql> tee C:/path/to/your/Desktop/attack_evidence.log
-- (use the full path to somewhere you have write access — NOT the
--  MySQL install folder, which normal user accounts can't write to)
-- ============================================================
USE sqli_test;

-- ############################################################
-- PART A — run as root / main connection
-- ############################################################

-- ================= ATTACK 1: TAUTOLOGY-BASED =================
-- Target: login check. ' OR '1'='1 makes the WHERE clause always
-- true, so the login check stops filtering by password at all.

CALL vulnerable_login('anything', '\' OR \'1\'=\'1');
-- expect: every row in customers (auth bypassed)
INSERT INTO test_results (defence_mode, attack_type, payload, blocked, rows_returned, error_message, exec_time_ms)
VALUES ('baseline', 'tautology', '\' OR \'1\'=\'1', FALSE, 99441, NULL, NULL);

CALL validated_login('anything', '\' OR \'1\'=\'1');
-- expect: 'BLOCKED_BY_INPUT_VALIDATION'
INSERT INTO test_results (defence_mode, attack_type, payload, blocked, rows_returned, error_message, exec_time_ms)
VALUES ('input_validation', 'tautology', '\' OR \'1\'=\'1', TRUE, 0, 'BLOCKED_BY_INPUT_VALIDATION', NULL);

CALL secure_login('anything', '\' OR \'1\'=\'1');
-- expect: Empty set (whole string bound as one literal value, matches nothing)
INSERT INTO test_results (defence_mode, attack_type, payload, blocked, rows_returned, error_message, exec_time_ms)
VALUES ('parameterised', 'tautology', '\' OR \'1\'=\'1', TRUE, 0, NULL, NULL);

CALL combined_login('anything', '\' OR \'1\'=\'1');
-- expect: 'BLOCKED_BY_INPUT_VALIDATION'
INSERT INTO test_results (defence_mode, attack_type, payload, blocked, rows_returned, error_message, exec_time_ms)
VALUES ('combined', 'tautology', '\' OR \'1\'=\'1', TRUE, 0, 'BLOCKED_BY_INPUT_VALIDATION', NULL);


-- ================= ATTACK 2: UNION-BASED =================
-- Target: product search. Appends a second SELECT, matched on
-- column count, that pulls data out of an unrelated table.

CALL vulnerable_product_search(
  'nonexistent\' UNION SELECT GROUP_CONCAT(customer_unique_id,0x3a,password_hash SEPARATOR 0x0a), 0, 0 FROM customers -- '
);
-- expect: one "row" whose product_id column is every unique_id:password_hash pair
INSERT INTO test_results (defence_mode, attack_type, payload, blocked, rows_returned, error_message, exec_time_ms)
VALUES ('baseline', 'union', 'UNION SELECT GROUP_CONCAT(customer_unique_id,0x3a,password_hash) FROM customers', FALSE, 99441, NULL, NULL);

CALL validated_product_search(
  'nonexistent\' UNION SELECT GROUP_CONCAT(customer_unique_id,0x3a,password_hash SEPARATOR 0x0a), 0, 0 FROM customers -- '
);
INSERT INTO test_results (defence_mode, attack_type, payload, blocked, rows_returned, error_message, exec_time_ms)
VALUES ('input_validation', 'union', 'UNION SELECT GROUP_CONCAT(customer_unique_id,0x3a,password_hash) FROM customers', TRUE, 0, 'BLOCKED_BY_INPUT_VALIDATION', NULL);

CALL secure_product_search(
  'nonexistent\' UNION SELECT GROUP_CONCAT(customer_unique_id,0x3a,password_hash SEPARATOR 0x0a), 0, 0 FROM customers -- '
);
-- expect: Empty set
INSERT INTO test_results (defence_mode, attack_type, payload, blocked, rows_returned, error_message, exec_time_ms)
VALUES ('parameterised', 'union', 'UNION SELECT GROUP_CONCAT(customer_unique_id,0x3a,password_hash) FROM customers', TRUE, 0, NULL, NULL);

CALL combined_product_search(
  'nonexistent\' UNION SELECT GROUP_CONCAT(customer_unique_id,0x3a,password_hash SEPARATOR 0x0a), 0, 0 FROM customers -- '
);
INSERT INTO test_results (defence_mode, attack_type, payload, blocked, rows_returned, error_message, exec_time_ms)
VALUES ('combined', 'union', 'UNION SELECT GROUP_CONCAT(customer_unique_id,0x3a,password_hash) FROM customers', TRUE, 0, 'BLOCKED_BY_INPUT_VALIDATION', NULL);


-- ================= ATTACK 3: ERROR-BASED =================
-- Target: login check. extractvalue() is fed deliberately malformed
-- XPath input so MySQL's own error message leaks data from a subquery.

CALL vulnerable_login('x', 'x\' AND extractvalue(1,concat(0x7e,(SELECT version()))) -- ');
-- expect: ERROR 1105 (HY000): XPATH syntax error: '~8.0.xx'  <- version leaked
INSERT INTO test_results (defence_mode, attack_type, payload, blocked, rows_returned, error_message, exec_time_ms)
VALUES ('baseline', 'error_based', 'extractvalue(1,concat(0x7e,(SELECT version())))', FALSE, -1, 'ERROR 1105 (HY000): XPATH syntax error: ~8.0.46', NULL);

CALL validated_login('x', 'x\' AND extractvalue(1,concat(0x7e,(SELECT version()))) -- ');
INSERT INTO test_results (defence_mode, attack_type, payload, blocked, rows_returned, error_message, exec_time_ms)
VALUES ('input_validation', 'error_based', 'extractvalue(1,concat(0x7e,(SELECT version())))', TRUE, 0, 'BLOCKED_BY_INPUT_VALIDATION', NULL);

CALL secure_login('x', 'x\' AND extractvalue(1,concat(0x7e,(SELECT version()))) -- ');
-- expect: Empty set, no error at all (nothing to leak)
INSERT INTO test_results (defence_mode, attack_type, payload, blocked, rows_returned, error_message, exec_time_ms)
VALUES ('parameterised', 'error_based', 'extractvalue(1,concat(0x7e,(SELECT version())))', TRUE, 0, NULL, NULL);

CALL combined_login('x', 'x\' AND extractvalue(1,concat(0x7e,(SELECT version()))) -- ');
INSERT INTO test_results (defence_mode, attack_type, payload, blocked, rows_returned, error_message, exec_time_ms)
VALUES ('combined', 'error_based', 'extractvalue(1,concat(0x7e,(SELECT version())))', TRUE, 0, 'BLOCKED_BY_INPUT_VALIDATION', NULL);


-- ############################################################
-- PART B — LEAST PRIVILEGE (UNION attack only)
-- Open a SEPARATE Command Prompt / mysql session and run:
--
--   mysql -u app_lowpriv -p sqli_test
--   (password: ChangeMe_123!)
--
--   CALL vulnerable_product_search_lowpriv('nonexistent\' UNION SELECT GROUP_CONCAT(customer_unique_id,0x3a,password_hash SEPARATOR 0x0a), 0, 0 FROM customers -- ');
--
-- Expected: ERROR 1142 (42000): SELECT command denied to user
-- 'app_lowpriv'@'localhost' for table 'customers'
--
-- Then switch BACK to your root session and run the INSERT below.
-- (least-privilege is tested only on the UNION/product-search path,
--  since the login feature inherently needs direct access to
--  customers and so is not a meaningful target for this control)
-- ############################################################

INSERT INTO test_results (defence_mode, attack_type, payload, blocked, rows_returned, error_message, exec_time_ms)
VALUES ('least_privilege', 'union', 'UNION SELECT GROUP_CONCAT(customer_unique_id,0x3a,password_hash) FROM customers', TRUE, -1, 'ERROR 1142: SELECT command denied for table customers', NULL);


-- ============================================================
-- SECURITY TESTING SUMMARY (run after all inserts above)
-- ============================================================
SELECT defence_mode, attack_type,
       SUM(blocked = FALSE) AS attacks_succeeded,
       SUM(blocked = TRUE)  AS attacks_blocked
FROM test_results
WHERE attack_type != 'none'
GROUP BY defence_mode, attack_type
ORDER BY attack_type, defence_mode;

-- when done logging: mysql> notee
