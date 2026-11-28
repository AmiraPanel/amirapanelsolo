-- Host ports (127.0.0.1) a compose stack publishes: a load balancer of the
-- account may point at them like at its apps' and containers' ports.
ALTER TABLE compose_stacks ADD COLUMN IF NOT EXISTS host_ports INTEGER[] NOT NULL DEFAULT '{}';
