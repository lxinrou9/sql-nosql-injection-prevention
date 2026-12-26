-- ============================================================
-- STEP 2: THE "VULNERABLE APPLICATION LAYER"
-- These procedures build SQL by string concatenation, exactly the
-- way an unsafe PHP/Java/Python app would do it
-- (e.g. "SELECT ... WHERE user = '" + input + "'").
-- This is the BASELINE / attack-surface for all three attack types.
-- ============================================================
USE sqli_test;

DELIMITER $$

-- ---------- Target 1: a login check (used for TAUTOLOGY + ERROR-BASED) ----------
DROP PROCEDURE IF EXISTS vulnerable_login$$
CREATE PROCEDURE vulnerable_login(IN p_username VARCHAR(500), IN p_password VARCHAR(500))
BEGIN
    SET @sql = CONCAT(
        "SELECT customer_id, customer_unique_id, role FROM customers ",
        "WHERE customer_unique_id = '", p_username, "' ",
        "AND password_hash = '", p_password, "'"
    );
    PREPARE stmt FROM @sql;
    EXECUTE stmt;
    DEALLOCATE PREPARE stmt;
END$$

-- ---------- Target 2: a product search box (used for UNION-BASED) ----------
-- Runs as SQL SECURITY DEFINER (MySQL's default): executes with the
-- privileges of whoever CREATED it, not whoever CALLS it. Fine for the
-- baseline/input-validation/parameterised tests, which all connect as
-- the same (root) account anyway.
DROP PROCEDURE IF EXISTS vulnerable_product_search$$
CREATE PROCEDURE vulnerable_product_search(IN p_product_id VARCHAR(500))
BEGIN
    SET @sql = CONCAT(
        "SELECT product_id, price, freight_value FROM order_items ",
        "WHERE product_id = '", p_product_id, "'"
    );
    PREPARE stmt FROM @sql;
    EXECUTE stmt;
    DEALLOCATE PREPARE stmt;
END$$

-- ---------- Target 2b: INVOKER-mode twin, used ONLY for least-privilege testing ----------
-- SQL SECURITY INVOKER makes this procedure run with the CALLING
-- account's own privileges instead of the creator's. Without this,
-- testing "least privilege" against the DEFINER procedure above would
-- be meaningless: it would silently run as root no matter who calls it,
-- and the restriction would never actually get exercised.
DROP PROCEDURE IF EXISTS vulnerable_product_search_lowpriv$$
CREATE PROCEDURE vulnerable_product_search_lowpriv(IN p_product_id VARCHAR(500))
SQL SECURITY INVOKER
BEGIN
    SET @sql = CONCAT(
        "SELECT product_id, price, freight_value FROM order_items ",
        "WHERE product_id = '", p_product_id, "'"
    );
    PREPARE stmt FROM @sql;
    EXECUTE stmt;
    DEALLOCATE PREPARE stmt;
END$$

DELIMITER ;

-- Quick functional sanity check (normal, non-malicious input)
CALL vulnerable_login('290c77bc529b7ac935b93aa66c333dc3', 'wrong_password_on_purpose');
CALL vulnerable_product_search('4244733e06e7ecb4970a6e2683c13e61');
