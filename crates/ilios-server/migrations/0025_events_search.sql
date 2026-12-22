-- No query uses this index (containment on the whole document); it was the
-- most expensive one to maintain while ingesting. The indexes that serve the
-- event search are built in the background by the server, on ended days only
-- (src/db/search_index.rs).
DROP INDEX IF EXISTS events_data_gin_idx;
