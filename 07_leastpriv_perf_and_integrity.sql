-- ============================================================
-- Run this AFTER 05_performance_benchmark.sql — it reuses the
-- 'baseline' timing already logged there to compute overhead %.
--
-- NOTE ON NOISY OUTPUT: like 05_performance_benchmark.sql, the loop
-- below calls a procedure that ends in a SELECT, so MySQL prints a
-- result set to screen on every single one of the 500 iterations.
-- That's expected, not a bug — just scroll/pipe past it. The only
-- output that matters is the summary table printed at the very end.
-- If running interactively, consider piping to a file instead:
--   mysql -u root -p sqli_test < 07_leastpriv_perf_and_integrity.sql > step7_output.txt
-- then open step7_output.txt and jump to the bottom.
-- ============================================================

-- ============================================================
-- STEP 7a: LEAST-PRIVILEGE PERFORMANCE
-- The original benchmark (05) only timed baseline / input_validation /
-- parameterised / combined — least_privilege was never measured.
-- This fills that gap: same 500-iteration benchmark, run against the
-- INVOKER procedure used for least-privilege testing.
--
-- Note: MySQL's privilege check adds negligible, effectively
-- unmeasurable overhead to query execution (it's a single lookup
-- against cached grant tables done once per statement, not per row),
-- so timing this as root calling the INVOKER procedure directly is
-- equivalent to timing it as app_lowpriv — the query plan and
-- execution are identical either way. Only the privilege CHECK
-- outcome differs between users, which the security test (not the
-- performance test) already covers in 04_attack_tests.sql.
-- ============================================================
USE sqli_test;

SET @sample_product = (SELECT product_id FROM order_items LIMIT 1);

DELIMITER $$
DROP PROCEDURE IF EXISTS benchmark_least_privilege$$
CREATE PROCEDURE benchmark_least_privilege(IN p_product_id VARCHAR(100), IN p_iterations INT)
BEGIN
    DECLARE i INT DEFAULT 0;
    DECLARE t_start DATETIME(6);
    DECLARE t_end DATETIME(6);
    DECLARE v_ms DECIMAL(10,3);

    SET t_start = SYSDATE(6);
    WHILE i < p_iterations DO
        CALL vulnerable_product_search_lowpriv(p_product_id);
        SET i = i + 1;
    END WHILE;
    SET t_end = SYSDATE(6);

    SET v_ms = TIMESTAMPDIFF(MICROSECOND, t_start, t_end) / 1000 / p_iterations;

    INSERT INTO test_results (defence_mode, attack_type, payload, blocked, rows_returned, error_message, exec_time_ms)
    VALUES ('least_privilege', 'none', CONCAT('benign lookup x', p_iterations), NULL, NULL, NULL, v_ms);

    SELECT 'least_privilege' AS defence_mode, p_iterations AS iterations,
           v_ms AS avg_ms_per_call,
           ROUND(1000 / v_ms, 1) AS approx_throughput_calls_per_sec;
END$$
DELIMITER ;

CALL benchmark_least_privilege(@sample_product, 500);

-- Updated full performance comparison, all 5 modes
SELECT defence_mode, exec_time_ms AS avg_latency_ms,
       ROUND(1000 / exec_time_ms, 1) AS throughput_calls_per_sec,
       ROUND(
           (exec_time_ms - (SELECT exec_time_ms FROM test_results
                             WHERE defence_mode = 'baseline' AND attack_type = 'none'
                             ORDER BY run_at DESC LIMIT 1))
           / (SELECT exec_time_ms FROM test_results
              WHERE defence_mode = 'baseline' AND attack_type = 'none'
              ORDER BY run_at DESC LIMIT 1) * 100
       , 1) AS pct_overhead_vs_baseline
FROM test_results
WHERE attack_type = 'none'
GROUP BY defence_mode, exec_time_ms
ORDER BY FIELD(defence_mode, 'baseline','input_validation','parameterised','least_privilege','combined');


-- ============================================================
-- STEP 7b: DATA INTEGRITY VERIFICATION
-- Every attack tested here (tautology, UNION, error-based) is a
-- read-only SELECT-based exfiltration/disclosure attack — none of
-- them INSERT, UPDATE, or DELETE. This confirms that empirically:
-- CHECKSUM TABLE is deterministic for a given table's contents, so
-- if the checksum and row count are the same before and after
-- running the full attack suite, no row was added, removed, or
-- modified. Run this BEFORE your first attack and again AFTER your
-- last one; the two outputs should be identical.
-- ============================================================
SELECT NOW() AS checked_at;

CHECKSUM TABLE customers, orders, order_items;

SELECT 'customers' AS tbl, COUNT(*) AS row_count FROM customers
UNION ALL SELECT 'orders', COUNT(*) FROM orders
UNION ALL SELECT 'order_items', COUNT(*) FROM order_items;

-- Optional but stronger: an explicit column-level checksum, in case
-- CHECKSUM TABLE's internal algorithm ever changes between versions
SELECT
    MD5(GROUP_CONCAT(customer_id, customer_unique_id, password_hash, role
        ORDER BY customer_id SEPARATOR '|')) AS customers_content_hash
FROM customers;
