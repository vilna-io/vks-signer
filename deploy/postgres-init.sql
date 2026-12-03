\set ON_ERROR_STOP on
\getenv migrator_password MIGRATOR_PASSWORD
\getenv api_password API_PASSWORD
\getenv signer_password SIGNER_PASSWORD

CREATE ROLE vks_signer_api NOLOGIN;
CREATE ROLE vks_signer_signer NOLOGIN;
CREATE ROLE vks_migrator LOGIN PASSWORD :'migrator_password';
CREATE ROLE vks_api LOGIN PASSWORD :'api_password';
CREATE ROLE vks_worker LOGIN PASSWORD :'signer_password';
GRANT vks_signer_api TO vks_api;
GRANT vks_signer_signer TO vks_worker;

ALTER DATABASE vks_signer OWNER TO vks_migrator;
REVOKE ALL ON DATABASE vks_signer FROM PUBLIC;
GRANT CONNECT ON DATABASE vks_signer TO vks_migrator, vks_api, vks_worker;
ALTER SCHEMA public OWNER TO vks_migrator;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
