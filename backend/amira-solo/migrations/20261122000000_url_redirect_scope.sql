-- Redirects page, MiraServe variant: what a redirect covers, and whether the
-- visitor's query string is kept.
--
--   scope       path         one exact path (what every row was until now)
--               folder       a folder and everything below it; the rest of
--                            the path is kept (/old/a/b -> /new/a/b)
--               site         every path of the site, to another host
--               www_to_apex  www.<domain> -> <domain>
--               apex_to_www  <domain> -> www.<domain>
--   keep_query  add the request's query string to the destination
--
-- The Nginx product writes rows with scope 'path' only and never reads
-- keep_query; rows of another scope are left out of its include.
ALTER TABLE url_redirects ADD COLUMN IF NOT EXISTS scope TEXT NOT NULL DEFAULT 'path';
ALTER TABLE url_redirects ADD COLUMN IF NOT EXISTS keep_query BOOLEAN NOT NULL DEFAULT FALSE;
