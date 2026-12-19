-- Dencord: общий каталог аккаунтов и заявки в друзья для Supabase
-- Вставьте весь файл в Supabase Dashboard -> SQL Editor -> New query -> Run.
-- Пароли здесь НЕ хранятся: их обрабатывает Supabase Auth.

create extension if not exists pgcrypto;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  username text not null,
  username_lower text not null unique,
  display_name text not null,
  avatar_color text not null default '#5865f2',
  created_at timestamptz not null default now()
);

create table if not exists public.friend_requests (
  id uuid primary key default gen_random_uuid(),
  sender_id uuid not null references auth.users(id) on delete cascade,
  receiver_id uuid not null references auth.users(id) on delete cascade,
  status text not null default 'pending' check (status in ('pending','accepted','declined')),
  created_at timestamptz not null default now(),
  constraint friend_request_not_self check (sender_id <> receiver_id)
);

-- Нельзя создать две активные связи в любом направлении.
create unique index if not exists friend_requests_one_active_pair
  on public.friend_requests (least(sender_id, receiver_id), greatest(sender_id, receiver_id))
  where status in ('pending','accepted');

create index if not exists friend_requests_sender_idx on public.friend_requests(sender_id);
create index if not exists friend_requests_receiver_idx on public.friend_requests(receiver_id);

alter table public.profiles enable row level security;
alter table public.friend_requests enable row level security;

-- Каталог профилей читают только вошедшие в систему пользователи.
drop policy if exists "profiles readable by authenticated" on public.profiles;
create policy "profiles readable by authenticated"
  on public.profiles for select to authenticated using (true);

drop policy if exists "profile owner can insert" on public.profiles;
create policy "profile owner can insert"
  on public.profiles for insert to authenticated
  with check (id = auth.uid());

drop policy if exists "profile owner can update" on public.profiles;
create policy "profile owner can update"
  on public.profiles for update to authenticated
  using (id = auth.uid()) with check (id = auth.uid());

-- Видеть заявку могут только её отправитель и получатель.
drop policy if exists "participants can read friend requests" on public.friend_requests;
create policy "participants can read friend requests"
  on public.friend_requests for select to authenticated
  using (sender_id = auth.uid() or receiver_id = auth.uid());

-- Отправить заявку можно только от своего имени и только со статусом pending.
drop policy if exists "users can send own friend requests" on public.friend_requests;
create policy "users can send own friend requests"
  on public.friend_requests for insert to authenticated
  with check (sender_id = auth.uid() and receiver_id <> auth.uid() and status = 'pending');

-- Принять или отклонить заявку может только получатель.
drop policy if exists "receiver can respond to friend request" on public.friend_requests;
create policy "receiver can respond to friend request"
  on public.friend_requests for update to authenticated
  using (receiver_id = auth.uid() and status = 'pending')
  with check (receiver_id = auth.uid() and status in ('accepted','declined'));

-- Любой участник связи может удалить заявку/дружбу.
drop policy if exists "participants can delete friend requests" on public.friend_requests;
create policy "participants can delete friend requests"
  on public.friend_requests for delete to authenticated
  using (sender_id = auth.uid() or receiver_id = auth.uid());

-- Автоматически создаём публичный профиль при регистрации через Supabase Auth.
create or replace function public.dencord_create_profile_for_new_auth_user()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  chosen_username text;
  username_key text;
begin
  chosen_username := trim(coalesce(new.raw_user_meta_data->>'username', split_part(coalesce(new.email,''),'@',1), 'user'));
  if length(chosen_username) < 2 then
    chosen_username := 'user' || substr(new.id::text,1,6);
  end if;
  username_key := lower(chosen_username);
  if exists(select 1 from public.profiles p where p.username_lower = username_key) then
    chosen_username := chosen_username || substr(new.id::text,1,4);
    username_key := lower(chosen_username);
  end if;
  insert into public.profiles(id, username, username_lower, display_name, avatar_color)
  values(new.id, chosen_username, username_key, chosen_username, '#5865f2')
  on conflict (id) do nothing;
  return new;
end;
$$;

drop trigger if exists dencord_auth_user_profile on auth.users;
create trigger dencord_auth_user_profile
after insert on auth.users
for each row execute procedure public.dencord_create_profile_for_new_auth_user();

-- Явно выдаём API-доступ вошедшим пользователям; RLS-политики выше
-- всё равно ограничивают строки только собственным профилем/заявками.
grant usage on schema public to authenticated;
grant select, insert, update on public.profiles to authenticated;
grant select, insert, update, delete on public.friend_requests to authenticated;
