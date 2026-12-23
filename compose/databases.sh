#!/bin/sh
# Runs once on an empty volume: one role per job, each with its own password.
set -eu
psql -v ON_ERROR_STOP=1 -U postgres \
  -v owner="$TG_OWNER_PASSWORD" -v app="$TG_APP_PASSWORD" -v shop="$SHOP_OWNER_PASSWORD" \
  -v gate="$SHOP_GATE_PASSWORD" -v report="$SHOP_REPORT_PASSWORD" <<'SQL'
CREATE ROLE tg_owner LOGIN PASSWORD :'owner';
CREATE ROLE tg_app LOGIN PASSWORD :'app';
CREATE ROLE shop_owner LOGIN PASSWORD :'shop';
CREATE ROLE shop_gate LOGIN PASSWORD :'gate';
CREATE ROLE shop_report LOGIN PASSWORD :'report';
ALTER ROLE shop_report SET temp_file_limit = '50MB';
CREATE DATABASE taskgate OWNER tg_owner;
CREATE DATABASE shop OWNER shop_owner;
REVOKE ALL ON DATABASE taskgate, shop FROM PUBLIC;
GRANT CONNECT ON DATABASE taskgate TO tg_app;
GRANT CONNECT ON DATABASE shop TO shop_gate, shop_report;
SQL
PGPASSWORD="$SHOP_OWNER_PASSWORD" psql -v ON_ERROR_STOP=1 -q -U shop_owner -d shop -f /shop.sql
