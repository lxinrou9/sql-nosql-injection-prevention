-- ============================================================
-- STEP 5: PERFORMANCE TESTING
-- Measures the latency COST of each defence on *normal, legitimate*
-- traffic (not attack payloads — timing a crashed/error query isn't
-- meaningful). This answers: "does blocking SQLi slow the app down?"
-- Metrics produced: avg latency (ms/call) and throughput (calls/sec).
-- ============================================================
USE sqli_test;

DELIMITER $$
DROP PROCEDURE IF EXISTS benchmark_product_search$$
CREATE PROCEDURE benchmark_product_search(
    IN p_mode VARCHAR(30),        -- 'baseline' | 'input_validation' | 'parameterised' | 'combined'
    IN p_product_id VARCHAR(100),
    IN p_iterations INT
)
BEGIN
    DECLARE i INT DEFAULT 0;
    DECLARE t_start DATETIME(6);
    DECLARE t_end DATETIME(6);
    DECLARE v_ms DECIMAL(10,3);

    SET t_start = SYSDATE(6);
    WHILE i < p_iterations DO
        CASE p_mode
            WHEN 'baseline'         THEN CALL vulnerable_product_search(p_product_id);
            WHEN 'input_validation' THEN CALL validated_product_search(p_product_id);
            WHEN 'parameterised'    THEN CALL secure_product_search(p_product_id);
            WHEN 'combined'         THEN CALL combined_product_search(p_product_id);
        END CASE;
        SET i = i + 1;
    END WHILE;
    SET t_end = SYSDATE(6);

    SET v_ms = TIMESTAMPDIFF(MICROSECOND, t_start, t_end) / 1000 / p_iterations;

    INSERT INTO test_results (defence_mode, attack_type, payload, blocked, rows_returned, error_message, exec_time_ms)
    VALUES (p_mode, 'none', CONCAT('benign lookup x', p_iterations), NULL, NULL, NULL, v_ms);

    SELECT p_mode AS defence_mode, p_iterations AS iterations,
           v_ms AS avg_ms_per_call,
           ROUND(1000 / v_ms, 1) AS approx_throughput_calls_per_sec;
END$$
DELIMITER ;

-- ------------------------------------------------------------
-- Run the same legitimate lookup N times through each defence mode.
-- Use a real product_id that exists in your data for a fair, equal test:
-- ------------------------------------------------------------
SET @sample_product = (SELECT product_id FROM order_items LIMIT 1);

CALL benchmark_product_search('baseline',         @sample_product, 500);
CALL benchmark_product_search('input_validation',  @sample_product, 500);
CALL benchmark_product_search('parameterised',     @sample_product, 500);
CALL benchmark_product_search('combined',          @sample_product, 500);

-- ------------------------------------------------------------
-- Final comparison table for your report (latency overhead %, throughput)
-- ------------------------------------------------------------
SELECT
    defence_mode,
    exec_time_ms AS avg_latency_ms,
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
ORDER BY FIELD(defence_mode, 'baseline','input_validation','parameterised','combined');

-- ------------------------------------------------------------
-- EXPORT for charting in your report (Excel/Word table or a chart):
-- ------------------------------------------------------------
SELECT * FROM test_results INTO OUTFILE '/tmp/sqli_test_results.csv'
FIELDS TERMINATED BY ',' OPTIONALLY ENCLOSED BY '"'
LINES TERMINATED BY '\n';
-- if OUTFILE is blocked by secure_file_priv, instead just run
-- SELECT * FROM test_results;  and export from your SQL client's GUI
-- (e.g. right-click result grid -> Export), or ask me to turn this into
-- a chart/table for the report once you've pasted the numbers back.
