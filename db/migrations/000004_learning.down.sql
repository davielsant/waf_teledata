DROP FUNCTION IF EXISTS note_rule_deployments(text, bigint[]);
DROP FUNCTION IF EXISTS node_generated_rules();
DROP TABLE IF EXISTS false_positive_reports, approvals, rule_deployments, rule_versions, rules,
    candidate_rule_tests, candidate_rules, learning_jobs, learning_settings;
DROP FUNCTION IF EXISTS candidate_rule_tests_learning_guard();
DROP FUNCTION IF EXISTS candidate_rules_learning_guard();
DROP SEQUENCE IF EXISTS generated_rule_id_seq;
