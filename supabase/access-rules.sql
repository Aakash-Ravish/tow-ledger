-- Tow Ledger access rules
-- Run in Supabase: SQL Editor > New query. Safe to run again.
--
-- Before running:
--   1. Export the jobs and expenses tables as CSV.
--   2. Create each person under Authentication > Users.
--   3. Turn off public sign-ups in the Authentication settings.
--   4. Replace the example emails below IN THE SUPABASE EDITOR ONLY.
--      This repository is public, so don't save real emails in this file.
--
-- Everyone listed can see, add and delete all jobs and expenses.
-- Everyone else, signed in or not, gets nothing.
-- If any step fails, nothing is changed.

begin;

create table if not exists public.app_users (
  user_id uuid primary key references auth.users (id) on delete cascade
);
alter table public.app_users enable row level security;
revoke all on public.app_users from public, anon, authenticated;
grant select on public.app_users to authenticated;

-- The list of people allowed in. Re-running replaces the whole list.
do $$
declare
  allowed text[] := array[
    'you@example.com',
    'driver@example.com'
  ];
  missing text;
begin
  select string_agg(e, ', ') into missing
  from unnest(allowed) as e
  where not exists (select 1 from auth.users u where lower(u.email) = lower(trim(e)));
  if missing is not null then
    raise exception 'No Supabase login exists for: %. Nothing was changed.', missing;
  end if;

  delete from public.app_users;
  insert into public.app_users (user_id)
  select u.id from auth.users u
  where lower(u.email) in (select lower(trim(e)) from unnest(allowed) as e);
end $$;

-- Remove every existing rule on these tables. One leftover open rule would
-- keep the data public, because Postgres allows access if any rule matches.
do $$
declare p record;
begin
  for p in
    select tablename, policyname from pg_policies
    where schemaname = 'public' and tablename in ('jobs', 'expenses', 'app_users')
  loop
    execute format('drop policy %I on public.%I', p.policyname, p.tablename);
  end loop;
end $$;

create policy "see own entry" on public.app_users
  for select to authenticated using (user_id = (select auth.uid()));

alter table public.jobs enable row level security;
alter table public.expenses enable row level security;
revoke all on public.jobs, public.expenses from public, anon, authenticated;
grant select, insert, delete on public.jobs, public.expenses to authenticated;

create policy "listed users read" on public.jobs for select to authenticated
  using (exists (select 1 from public.app_users a where a.user_id = (select auth.uid())));
create policy "listed users add" on public.jobs for insert to authenticated
  with check (exists (select 1 from public.app_users a where a.user_id = (select auth.uid())));
create policy "listed users delete" on public.jobs for delete to authenticated
  using (exists (select 1 from public.app_users a where a.user_id = (select auth.uid())));

create policy "listed users read" on public.expenses for select to authenticated
  using (exists (select 1 from public.app_users a where a.user_id = (select auth.uid())));
create policy "listed users add" on public.expenses for insert to authenticated
  with check (exists (select 1 from public.app_users a where a.user_id = (select auth.uid())));
create policy "listed users delete" on public.expenses for delete to authenticated
  using (exists (select 1 from public.app_users a where a.user_id = (select auth.uid())));

commit;

-- Run each check below on its own: the editor shows only the last result.
-- Check 1: should list only the seven rules created above.
select tablename, policyname, roles, cmd from pg_policies
where schemaname = 'public' order by tablename, policyname;

-- Check 2: anything listed here is a view, or a table without access rules,
-- and may still be public. It should return no rows.
select c.relname, c.relkind from pg_class c
join pg_namespace n on n.oid = c.relnamespace
where n.nspname = 'public'
  and (c.relkind in ('v', 'm') or (c.relkind in ('r', 'p') and not c.relrowsecurity));
