-- Phase 8: security event retention (TD-20, doc 05 §4: 90 days by default). Daily partitions older
-- than the retention are dropped whole; rows that landed in the catch-all partition are deleted.
-- Run by the ingestor once a day through this definer function (it has no DDL rights of its own).
CREATE FUNCTION drop_security_event_partitions(keep_days integer) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE
    r       record;
    cutoff  date;
    dropped integer := 0;
BEGIN
    IF keep_days < 7 OR keep_days > 3650 THEN
        RAISE EXCEPTION 'keep_days must be 7..3650';
    END IF;
    cutoff := (now() AT TIME ZONE 'UTC')::date - keep_days;
    FOR r IN SELECT c.relname FROM pg_inherits i
             JOIN pg_class c ON c.oid = i.inhrelid
             JOIN pg_class p ON p.oid = i.inhparent
             WHERE p.relname = 'security_events' AND c.relname ~ '^security_events_[0-9]{8}$'
    LOOP
        -- A partition holds one day: drop it when that whole day is before the cutoff.
        IF to_date(substring(r.relname FROM 17), 'YYYYMMDD') < cutoff THEN
            EXECUTE format('DROP TABLE %I', r.relname);
            dropped := dropped + 1;
        END IF;
    END LOOP;
    DELETE FROM security_events_default WHERE ts < cutoff;
    RETURN dropped;
END $$;
REVOKE ALL ON FUNCTION drop_security_event_partitions(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION drop_security_event_partitions(integer) TO waf_ingestor;
