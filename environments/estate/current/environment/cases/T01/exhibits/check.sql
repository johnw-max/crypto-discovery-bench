SELECT snapshot, cohort FROM drill
WHERE reader_profile = 'drill-v4' AND snapshot = 'CTRL-4'
AND rows_read = rows_listed AND rows_listed > 0;
