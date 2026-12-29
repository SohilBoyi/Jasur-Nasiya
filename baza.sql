-- Nasiya daftari: har bir sotuvchi faqat o'z yozuvlarini ko'radi (RLS)
create table if not exists public.docs (
  owner uuid not null default auth.uid() references auth.users(id) on delete cascade,
  col text not null check (col in ('customers','deals','settings')),
  id text not null check (length(id) between 1 and 80),
  data jsonb not null check (jsonb_typeof(data) = 'object' and length(data::text) < 200000),
  updated_at timestamptz not null default now(),
  primary key (owner, col, id)
);
alter table public.docs enable row level security;
alter table public.docs force row level security;
revoke all on public.docs from anon, public;
grant select, insert, update, delete on public.docs to authenticated;

drop policy if exists docs_select on public.docs;
drop policy if exists docs_insert on public.docs;
drop policy if exists docs_update on public.docs;
drop policy if exists docs_delete on public.docs;
create policy docs_select on public.docs for select to authenticated using (owner = (select auth.uid()));
create policy docs_insert on public.docs for insert to authenticated with check (owner = (select auth.uid()));
create policy docs_update on public.docs for update to authenticated using (owner = (select auth.uid())) with check (owner = (select auth.uid()));
create policy docs_delete on public.docs for delete to authenticated using (owner = (select auth.uid()));

-- Bir qismini yangilash; to'lovlar bir-birini o'chirib yubormaydi
create or replace function public.patch_doc(p_col text, p_id text, p_data jsonb)
returns void language plpgsql security invoker set search_path = '' as $$
begin
  update public.docs set updated_at = now(),
    data = data || p_data || case when p_data ? 'pays'
      then jsonb_build_object('pays', coalesce(data->'pays','{}'::jsonb) || (p_data->'pays')) else '{}'::jsonb end
  where owner = (select auth.uid()) and col = p_col and id = p_id;
  if not found then raise exception 'not_found'; end if;
end $$;
revoke all on function public.patch_doc(text,text,jsonb) from public, anon;
grant execute on function public.patch_doc(text,text,jsonb) to authenticated;
