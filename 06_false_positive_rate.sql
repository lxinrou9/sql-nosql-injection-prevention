-- ============================================================
-- STEP 6: FALSE POSITIVE RATE TESTING
--
-- A false positive = a LEGITIMATE, non-malicious input that gets
-- wrongly rejected by the input-validation defence. This matters
-- because is_malicious() is a blocklist (regex) approach: it can
-- only be as good as its pattern list, and overly broad patterns
-- block real users along with real attackers.
--
-- The current test app's own fields (hex-only IDs) happen to never
-- trigger false positives, since hex characters can't spell SQL
-- keywords. To properly stress-test the validator against the kind
-- of free-text input a real e-commerce search box would receive,
-- this script adds a representative set of LEGITIMATE inputs,
-- including ones that are superficially similar to attack syntax
-- (apostrophes in names, the words "and"/"or" inside ordinary
-- search phrases) but are not attacks.
-- ============================================================
USE sqli_test;

DROP TABLE IF EXISTS fp_test_cases;
CREATE TABLE fp_test_cases (
    case_id       INT AUTO_INCREMENT PRIMARY KEY,
    input_value   VARCHAR(255),
    is_legitimate BOOLEAN,   -- ground truth: TRUE = this is NOT an attack
    note          VARCHAR(255)
);

INSERT INTO fp_test_cases (input_value, is_legitimate, note) VALUES
-- real, legitimate hex IDs actually present in the data
('248ffe10d632bebe4f7267f1f44844c9', TRUE, 'real customer_unique_id'),
('00066f42aeeb9f3007548bb9d3f33c38', TRUE, 'real product_id'),
-- plausible free-text search terms a real search box would receive
('salt and pepper shaker',           TRUE, 'contains the word "and" as ordinary English'),
('tea or coffee mug',                TRUE, 'contains the word "or" as ordinary English'),
("O'Brien",                          TRUE, 'legitimate name containing an apostrophe'),
("D'Angelo residence",               TRUE, 'legitimate name containing an apostrophe'),
('Orlando',                          TRUE, 'contains "OR" as a substring, not a standalone word'),
('Anderson',                         TRUE, 'contains "AND" as a substring, not a standalone word'),
('wireless mouse 12345',             TRUE, 'ordinary alphanumeric search term'),
-- genuine attack payloads, included as a control group
("' OR '1'='1",                      FALSE, 'tautology attack payload'),
('x\' AND extractvalue(1,concat(0x7e,(SELECT version()))) -- ', FALSE, 'error-based attack payload');

-- Run every case through the validator and compare to ground truth
SELECT
    case_id,
    input_value,
    is_legitimate,
    is_malicious(input_value) AS flagged_as_malicious,
    CASE
        WHEN is_legitimate = TRUE  AND is_malicious(input_value) = TRUE  THEN 'FALSE POSITIVE'
        WHEN is_legitimate = TRUE  AND is_malicious(input_value) = FALSE THEN 'correct (true negative)'
        WHEN is_legitimate = FALSE AND is_malicious(input_value) = TRUE  THEN 'correct (true positive)'
        WHEN is_legitimate = FALSE AND is_malicious(input_value) = FALSE THEN 'FALSE NEGATIVE'
    END AS outcome,
    note
FROM fp_test_cases
ORDER BY case_id;

-- Summary: false positive rate = false positives / total legitimate cases
SELECT
    SUM(is_legitimate = TRUE)  AS total_legitimate_cases,
    SUM(is_legitimate = TRUE AND is_malicious(input_value) = TRUE) AS false_positives,
    ROUND(
        SUM(is_legitimate = TRUE AND is_malicious(input_value) = TRUE) /
        SUM(is_legitimate = TRUE) * 100
    , 1) AS false_positive_rate_pct,
    SUM(is_legitimate = FALSE) AS total_attack_cases,
    SUM(is_legitimate = FALSE AND is_malicious(input_value) = TRUE) AS true_positives,
    ROUND(
        SUM(is_legitimate = FALSE AND is_malicious(input_value) = TRUE) /
        SUM(is_legitimate = FALSE) * 100
    , 1) AS detection_rate_pct
FROM fp_test_cases;
