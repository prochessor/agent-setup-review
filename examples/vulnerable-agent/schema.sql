-- Example Supabase schema with an RLS mistake. Fake, offline, for the demo only.

create table public.profiles (
  id bigint primary key generated always as identity,
  full_name text,
  city text
);
-- No "enable row level security" for public.profiles, so the public anon key can read every row.

create table public.events (
  id bigint primary key generated always as identity,
  name text
);
alter table public.events disable row level security;

-- This one is fine: a table in a private schema is not reached by the anon key.
create table private.audit_log (
  id bigint primary key generated always as identity,
  note text
);

-- A storage bucket left open to anyone with the link.
insert into storage.buckets (id, name, public) values ('uploads', 'uploads', true);
