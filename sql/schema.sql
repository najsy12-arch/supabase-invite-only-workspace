begin;
create schema invite_demo_private;
revoke all on schema invite_demo_private from public, anon, authenticated;
grant usage on schema invite_demo_private to authenticated;

create table public.demo_workspaces (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null,
  name text not null check (length(name) between 1 and 100)
);
create table public.demo_workspace_members (
  workspace_id uuid references public.demo_workspaces on delete cascade,
  user_id uuid not null,
  primary key (workspace_id, user_id)
);
create table invite_demo_private.invites (
  token_hash bytea primary key,
  workspace_id uuid not null references public.demo_workspaces on delete cascade,
  recipient_id uuid not null,
  expires_at timestamptz not null,
  used_at timestamptz
);
create table public.demo_shared_notes (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null references public.demo_workspaces on delete cascade,
  body text not null check (length(body) <= 1000)
);
create index on public.demo_shared_notes(workspace_id);
create index on invite_demo_private.invites(workspace_id,recipient_id);
alter table public.demo_workspaces enable row level security;
alter table public.demo_workspace_members enable row level security;
alter table invite_demo_private.invites enable row level security;
alter table public.demo_shared_notes enable row level security;

create function invite_demo_private.is_member(w uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists(select 1 from public.demo_workspaces where id=w and owner_id=(select auth.uid()))
      or exists(select 1 from public.demo_workspace_members where workspace_id=w and user_id=(select auth.uid()))
$$;
revoke all on function invite_demo_private.is_member(uuid) from public, anon, authenticated;
grant execute on function invite_demo_private.is_member(uuid) to authenticated;

revoke all on public.demo_workspaces, public.demo_workspace_members, public.demo_shared_notes,
  invite_demo_private.invites from public, anon, authenticated;
grant select on public.demo_workspaces, public.demo_shared_notes to authenticated;
grant insert(workspace_id,body), update(body) on public.demo_shared_notes to authenticated;

create policy workspace_members_read on public.demo_workspaces for select to authenticated
using (invite_demo_private.is_member(id));
create policy notes_members_read on public.demo_shared_notes for select to authenticated
using (invite_demo_private.is_member(workspace_id));
create policy notes_members_insert on public.demo_shared_notes for insert to authenticated
with check (invite_demo_private.is_member(workspace_id));
create policy notes_members_update on public.demo_shared_notes for update to authenticated
using (invite_demo_private.is_member(workspace_id)) with check (invite_demo_private.is_member(workspace_id));

create function public.demo_create_space(label text) returns uuid
language plpgsql security definer set search_path = '' as $$
declare actor uuid := auth.uid(); result uuid;
begin
  if actor is null then raise exception 'sign in required' using errcode='42501'; end if;
  insert into public.demo_workspaces(owner_id,name) values(actor,btrim(label)) returning id into result;
  return result;
end
$$;

create function public.demo_invite_member(w uuid, recipient uuid) returns uuid
language plpgsql security definer set search_path = '' as $$
declare actor uuid := auth.uid(); token uuid := gen_random_uuid();
begin
  if actor is null or recipient is null or actor=recipient then
    raise exception 'invalid invite request' using errcode='42501'; end if;
  perform 1 from public.demo_workspaces where id=w and owner_id=actor for update;
  if not found then raise exception 'only the workspace owner can invite' using errcode='42501'; end if;
  insert into invite_demo_private.invites(token_hash,workspace_id,recipient_id,expires_at)
  values(sha256(convert_to(token::text,'UTF8')),w,recipient,clock_timestamp()+interval '24 hours');
  return token;
end
$$;

create function public.demo_accept_invite(token uuid) returns uuid
language plpgsql security definer set search_path = '' as $$
declare actor uuid := auth.uid(); code bytea := sha256(convert_to(token::text,'UTF8')); target uuid;
begin
  select workspace_id into target from invite_demo_private.invites where token_hash=code and recipient_id=actor;
  if actor is null or not found then raise exception 'invite unavailable' using errcode='42501'; end if;
  perform 1 from public.demo_workspaces where id=target for update;
  if not found then raise exception 'invite unavailable' using errcode='42501'; end if;
  update invite_demo_private.invites set used_at=clock_timestamp()
   where token_hash=code and recipient_id=actor and used_at is null and expires_at>clock_timestamp();
  if not found then raise exception 'invite unavailable' using errcode='42501'; end if;
  insert into public.demo_workspace_members(workspace_id,user_id) values(target,actor) on conflict do nothing;
  return target;
end
$$;

create function public.demo_remove_member(w uuid, recipient uuid) returns void
language plpgsql security definer set search_path = '' as $$
declare actor uuid := auth.uid();
begin
  perform 1 from public.demo_workspaces where id=w and owner_id=actor for update;
  if not found then raise exception 'only the workspace owner can remove members' using errcode='42501'; end if;
  delete from public.demo_workspace_members where workspace_id=w and user_id=recipient;
  update invite_demo_private.invites set used_at=clock_timestamp()
   where workspace_id=w and recipient_id=recipient and used_at is null;
end
$$;

revoke all on function public.demo_create_space(text), public.demo_invite_member(uuid,uuid),
  public.demo_accept_invite(uuid), public.demo_remove_member(uuid,uuid) from public, anon, authenticated;
grant execute on function public.demo_create_space(text), public.demo_invite_member(uuid,uuid),
  public.demo_accept_invite(uuid), public.demo_remove_member(uuid,uuid) to authenticated;
commit;
