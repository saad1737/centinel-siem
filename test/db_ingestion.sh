#! /usr/bin/env bash

for v in 1 4 10 20; do   
echo "================ VUS=$v (20s) ================";   
psql -U postgres -d centinel_test -q -c "TRUNCATE centinel.suspicious_logs;";   
VUS=$v DURATION_SEC=20 LINES_PER_FRAME=20 k6 run test/ingest_load_test.js;   
psql -U postgres -d centinel_test -c "SELECT count(*) AS committed_db_rows FROM centinel.suspicious_logs;"; 
done

psql -U postgres -d centinel_test -c "TRUNCATE centinel.suspicious_logs;";