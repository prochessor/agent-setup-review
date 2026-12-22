-- Example Supabase schema done right. Fake, offline, for the demo only.

create table public.profiles (
  id bigint primary key generated always as identity,
  full_name text,
  city text
);
alter table public.profiles enable row level security;

create policy "owner reads own profile"
  on public.profiles for select
  using (auth.uid() = id);
