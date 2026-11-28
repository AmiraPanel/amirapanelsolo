-- IPv4-only servers got A/AAAA rows with empty content (server_ipv6 = "" was
-- read as an address). PowerDNS rejects them; drop them.
DELETE FROM dns_records WHERE record_type IN ('A','AAAA') AND btrim(content) = '';
