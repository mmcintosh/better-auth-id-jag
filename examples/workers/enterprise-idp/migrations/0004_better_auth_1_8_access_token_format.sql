-- The column @better-auth/oauth-provider adds from 1.8.0-beta.11 (better-auth/better-auth#12656), for a database made
-- on 1.7 or on an earlier 1.8 pre-release (from examples/workers/schema.mts run on 1.8.0-beta.12 with the earlier
-- migrations applied). It can be empty, so existing rows are kept; 1.7 ignores it. Without it, 1.8 refuses to start:
-- "Database schema mismatch".
alter table "oauthResource" add column "accessTokenFormat" text;
