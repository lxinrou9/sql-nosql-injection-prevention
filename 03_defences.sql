-- ============================================================
-- STEP 3: THE FOUR DEFENCES (+ baseline = 5 setups)
-- 1. baseline              -> 02_vulnerable_app.sql (no defence)
-- 2. input_validation      -> reject suspicious input before running
-- 3. parameterised_queries -> real bind parameters (? placeholders)
-- 4. least_privilege       -> a DB account that physically cannot
--                             reach the customers table
-- 5. combined              -> validation + parameterised + least privilege
-- ============================================================
USE sqli_test;

-- ------------------------------------------------------------
-- 2) INPUT VALIDATION: a reusable "looks malicious?" check.
-- Flags classic SQLi markers: quotes, comment sequences, UNION,
-- boolean keywords next to quotes, extractvalue/updatexml, sleep().
-- ------------------------------------------------------------
DELIMITER $$
DROP FUNCTION IF EXISTS is_malicious$$
CREATE FUNCTION is_malicious(p_input VARCHAR(500)) RETURNS BOOLEAN
DETERMINISTIC
BEGIN
    IF p_input REGEXP '(--|#|/\\*|\\*/|;|\\bUNION\\b|\\bOR\\b|\\bAND\\b|\'|\\bEXTRACTVALUE\\b|\\bUPDATEXML\\b|\\bSLEEP\\b|\\bSELECT\\b)' THEN
        RETURN TRUE;
    END IF;
    RETURN FALSE;
END$$

DROP PROCEDURE IF EXISTS validated_login$$
CREATE PROCEDURE validated_login(IN p_username VARCHAR(500), IN p_password VARCHAR(500))
BEGIN
    IF is_malicious(p_username) OR is_malicious(p_password) THEN
        SELECT 'BLOCKED_BY_INPUT_VALIDATION' AS result;
    ELSE
        SET @sql = CONCAT(
            "SELECT customer_id, customer_unique_id, role FROM customers ",
            "WHERE customer_unique_id = '", p_username, "' ",
            "AND password_hash = '", p_password, "'"
        );
        PREPARE stmt FROM @sql;
        EXECUTE stmt;
        DEALLOCATE PREPARE stmt;
    END IF;
END$$

DROP PROCEDURE IF EXISTS validated_product_search$$
CREATE PROCEDURE validated_product_search(IN p_product_id VARCHAR(500))
BEGIN
    IF is_malicious(p_product_id) THEN
        SELECT 'BLOCKED_BY_INPUT_VALIDATION' AS result;
    ELSE
        SET @sql = CONCAT(
            "SELECT product_id, price, freight_value FROM order_items ",
            "WHERE product_id = '", p_product_id, "'"
        );
        PREPARE stmt FROM @sql;
        EXECUTE stmt;
        DEALLOCATE PREPARE stmt;
    END IF;
END$$

-- ------------------------------------------------------------
-- 3) PARAMETERISED QUERIES: input is bound as DATA, never concatenated
-- into the SQL text, so quotes/keywords inside it can't change the
-- query's structure at all.
-- ------------------------------------------------------------
DROP PROCEDURE IF EXISTS secure_login$$
CREATE PROCEDURE secure_login(IN p_username VARCHAR(500), IN p_password VARCHAR(500))
BEGIN
    SET @sql = 'SELECT customer_id, customer_unique_id, role FROM customers WHERE customer_unique_id = ? AND password_hash = ?';
    SET @u = p_username;
    SET @p = p_password;
    PREPARE stmt FROM @sql;
    EXECUTE stmt USING @u, @p;
    DEALLOCATE PREPARE stmt;
END$$

DROP PROCEDURE IF EXISTS secure_product_search$$
CREATE PROCEDURE secure_product_search(IN p_product_id VARCHAR(500))
BEGIN
    SET @sql = 'SELECT product_id, price, freight_value FROM order_items WHERE product_id = ?';
    SET @pid = p_product_id;
    PREPARE stmt FROM @sql;
    EXECUTE stmt USING @pid;
    DEALLOCATE PREPARE stmt;
END$$

-- ------------------------------------------------------------
-- 5) COMBINED DEFENCE: validation gate in front of the parameterised version
-- ------------------------------------------------------------
DROP PROCEDURE IF EXISTS combined_login$$
CREATE PROCEDURE combined_login(IN p_username VARCHAR(500), IN p_password VARCHAR(500))
BEGIN
    IF is_malicious(p_username) OR is_malicious(p_password) THEN
        SELECT 'BLOCKED_BY_INPUT_VALIDATION' AS result;
    ELSE
        CALL secure_login(p_username, p_password);
    END IF;
END$$

DROP PROCEDURE IF EXISTS combined_product_search$$
CREATE PROCEDURE combined_product_search(IN p_product_id VARCHAR(500))
BEGIN
    IF is_malicious(p_product_id) THEN
        SELECT 'BLOCKED_BY_INPUT_VALIDATION' AS result;
    ELSE
        CALL secure_product_search(p_product_id);
    END IF;
END$$

DELIMITER ;

-- ------------------------------------------------------------
-- 4) LEAST PRIVILEGE: an app account that can only read order_items,
-- with NO grants at all on customers. Run this block as root/admin.
-- ------------------------------------------------------------
CREATE OR REPLACE VIEW v_order_items_public AS
SELECT product_id, price, freight_value FROM order_items;

DROP USER IF EXISTS 'app_lowpriv'@'localhost';
CREATE USER 'app_lowpriv'@'localhost' IDENTIFIED BY 'ChangeMe_123!';

-- read access needed by the INVOKER procedure (it runs AS this user)
GRANT SELECT ON sqli_test.order_items TO 'app_lowpriv'@'localhost';
GRANT SELECT ON sqli_test.v_order_items_public TO 'app_lowpriv'@'localhost';

-- allowed to call the procedures a legitimate low-privilege app would use
GRANT EXECUTE ON PROCEDURE sqli_test.vulnerable_product_search_lowpriv TO 'app_lowpriv'@'localhost';
GRANT EXECUTE ON PROCEDURE sqli_test.secure_product_search            TO 'app_lowpriv'@'localhost';

-- deliberately NO grants anywhere on sqli_test.customers for this user
FLUSH PRIVILEGES;

-- To test least-privilege, connect as:
--   mysql -u app_lowpriv -p sqli_test
-- then CALL vulnerable_product_search_lowpriv(<union payload>);
-- it fails with "ERROR 1142: SELECT command denied... table 'customers'"
-- because this procedure runs with SQL SECURITY INVOKER (see 02_vulnerable_app.sql) —
-- a plain CALL vulnerable_product_search(...) would NOT fail here, since that
-- procedure's default SQL SECURITY DEFINER makes it run as the creating
-- (root) account regardless of who calls it.
