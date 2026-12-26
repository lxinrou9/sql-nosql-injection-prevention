-- ============================================================
-- STEP 8: FINAL, CLEAN PERFORMANCE SUMMARY
-- If you've run 05_performance_benchmark.sql more than once, your
-- test_results table has multiple timing rows per defence_mode.
-- This averages them into one clean row per mode for your report.
-- ============================================================
USE sqli_test;

SELECT defence_mode,
       ROUND(AVG(exec_time_ms),3) AS avg_latency_ms,
       ROUND(1000/AVG(exec_time_ms),1) AS throughput_calls_per_sec,
       ROUND(
           (AVG(exec_time_ms) - (SELECT AVG(exec_time_ms) FROM test_results WHERE defence_mode='baseline' AND attack_type='none'))
           / (SELECT AVG(exec_time_ms) FROM test_results WHERE defence_mode='baseline' AND attack_type='none') * 100
       , 1) AS pct_overhead_vs_baseline
FROM test_results
WHERE attack_type = 'none'
GROUP BY defence_mode
ORDER BY FIELD(defence_mode, 'baseline','input_validation','parameterised','least_privilege','combined');
